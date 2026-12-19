//! Per-account XDG default-browser integration for managed accounts.
//!
//! When direct network isolation is enabled, the agent installs its
//! `guardian-browser.desktop` handler as the account's default browser so links
//! opened from other applications go through the managed browser. Previous
//! default handlers are saved by UID and restored when isolation is disabled.
//!
//! The actual `mimeapps.list` edit runs in a helper process dropped to the
//! target user, so the root agent never writes into an untrusted home directory.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use users::os::unix::UserExt;

pub const MANAGED_BROWSER_DESKTOP_ID: &str = "guardian-browser.desktop";
pub const HANDLER_KEYS: [&str; 4] = [
    "x-scheme-handler/http",
    "x-scheme-handler/https",
    "text/html",
    "application/xhtml+xml",
];
const BACKUP_DIR: &str = "/var/lib/guardian-agent/browser-defaults";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct BrowserDefaultBackup {
    username: String,
    uid: u32,
    gid: u32,
    home: String,
    handlers: BTreeMap<String, Option<String>>,
}

fn is_section_header(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.len() >= 2 && trimmed.starts_with('[') && trimmed.ends_with(']')
}

fn section_name(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    trimmed.strip_prefix('[')?.strip_suffix(']')
}

fn find_section(lines: &[String], name: &str) -> Option<(usize, usize)> {
    let start = lines.iter().position(|line| {
        section_name(line).is_some_and(|section| section.trim() == name)
    })?;
    let end = lines
        .iter()
        .enumerate()
        .skip(start + 1)
        .find(|(_, line)| is_section_header(line))
        .map(|(index, _)| index)
        .unwrap_or(lines.len());
    Some((start, end))
}

fn parse_entry(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || is_section_header(trimmed) {
        return None;
    }
    let (key, value) = trimmed.split_once('=')?;
    Some((key.trim(), value.trim()))
}

fn ensure_default_section(lines: &mut Vec<String>) -> (usize, usize) {
    if find_section(lines, "Default Applications").is_none() {
        if !lines.is_empty() && !lines.last().is_some_and(|line| line.trim().is_empty()) {
            lines.push(String::new());
        }
        lines.push("[Default Applications]".to_string());
    }
    find_section(lines, "Default Applications").expect("default section was just ensured")
}

fn set_key_in_default_section(lines: &mut Vec<String>, key: &str, value: &str) {
    let (start, end) = ensure_default_section(lines);
    let matches = (start + 1..end)
        .filter(|index| {
            parse_entry(&lines[*index])
                .is_some_and(|(entry_key, _)| entry_key == key)
        })
        .collect::<Vec<_>>();

    if let Some(first) = matches.first().copied() {
        lines[first] = format!("{key}={value}");
        for index in matches.into_iter().skip(1).rev() {
            lines.remove(index);
        }
    } else {
        let mut insert_at = end;
        while insert_at > start + 1 && lines[insert_at - 1].trim().is_empty() {
            insert_at -= 1;
        }
        lines.insert(insert_at, format!("{key}={value}"));
    }
}

fn restore_key_in_default_section(
    lines: &mut Vec<String>,
    key: &str,
    previous: Option<&str>,
) {
    let Some((start, end)) = find_section(lines, "Default Applications") else {
        return;
    };
    let matches = (start + 1..end)
        .filter(|index| {
            parse_entry(&lines[*index])
                .is_some_and(|(entry_key, _)| entry_key == key)
        })
        .collect::<Vec<_>>();
    let Some(first) = matches.first().copied() else {
        return;
    };
    let current = parse_entry(&lines[first])
        .map(|(_, value)| value)
        .unwrap_or_default();
    if current != MANAGED_BROWSER_DESKTOP_ID {
        return;
    }

    for index in matches.into_iter().rev() {
        lines.remove(index);
    }
    if let Some(previous) = previous.filter(|value| !value.is_empty()) {
        let insert_at = first.min(lines.len());
        lines.insert(insert_at, format!("{key}={previous}"));
    }
}

fn render_lines(lines: Vec<String>) -> String {
    if lines.is_empty() {
        String::new()
    } else {
        let mut content = lines.join("\n");
        content.push('\n');
        content
    }
}

fn query_handlers(content: &str) -> BTreeMap<String, Option<String>> {
    let mut handlers = HANDLER_KEYS
        .iter()
        .map(|key| ((*key).to_string(), None))
        .collect::<BTreeMap<_, _>>();
    let lines = content.lines().map(str::to_string).collect::<Vec<_>>();
    if let Some((start, end)) = find_section(&lines, "Default Applications") {
        for line in &lines[start + 1..end] {
            if let Some((key, value)) = parse_entry(line) {
                if let Some(slot) = handlers.get_mut(key) {
                    if slot.is_none() && !value.is_empty() {
                        *slot = Some(value.to_string());
                    }
                }
            }
        }
    }
    handlers
}

fn apply_managed_default(content: &str) -> String {
    let mut lines = content.lines().map(str::to_string).collect::<Vec<_>>();
    for key in HANDLER_KEYS {
        set_key_in_default_section(&mut lines, key, MANAGED_BROWSER_DESKTOP_ID);
    }
    render_lines(lines)
}

fn restore_handlers(
    content: &str,
    handlers: &BTreeMap<String, Option<String>>,
) -> String {
    let mut lines = content.lines().map(str::to_string).collect::<Vec<_>>();
    for key in HANDLER_KEYS {
        let previous = handlers.get(key).and_then(|value| value.as_deref());
        restore_key_in_default_section(&mut lines, key, previous);
    }
    render_lines(lines)
}

fn mimeapps_path() -> Result<PathBuf, String> {
    let home = std::env::var("HOME")
        .map_err(|_| "HOME is not set for XDG browser configuration".to_string())?;
    let home_path = PathBuf::from(home);
    if !home_path.is_absolute() {
        return Err("HOME must be an absolute path for XDG browser configuration".to_string());
    }
    Ok(home_path.join(".config").join("mimeapps.list"))
}

fn read_mimeapps(path: &Path) -> Result<String, String> {
    match fs::read_to_string(path) {
        Ok(content) => Ok(content),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(format!("failed to read {}: {error}", path.display())),
    }
}

fn write_mimeapps(path: &Path, content: &str) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "mimeapps.list path has no parent directory".to_string())?;
    fs::create_dir_all(parent)
        .map_err(|error| format!("failed to create {}: {error}", parent.display()))?;
    let mode = fs::metadata(path)
        .ok()
        .map(|metadata| metadata.permissions().mode() & 0o777)
        .unwrap_or(0o644);
    let temp_path = parent.join(format!(
        ".mimeapps.list.guardian-tmp-{}",
        std::process::id()
    ));
    let _ = fs::remove_file(&temp_path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_path)
        .map_err(|error| format!("failed to create {}: {error}", temp_path.display()))?;
    if let Err(error) = file.write_all(content.as_bytes()) {
        let _ = fs::remove_file(&temp_path);
        return Err(format!("failed to write {}: {error}", temp_path.display()));
    }
    drop(file);
    if let Err(error) = fs::set_permissions(&temp_path, fs::Permissions::from_mode(mode)) {
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "failed to set permissions on {}: {error}",
            temp_path.display()
        ));
    }
    if let Err(error) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(format!("failed to install {}: {error}", path.display()));
    }
    Ok(())
}

/// Entry point for the internal helper subprocess (`--xdg-browser-helper`).
pub fn run_cli_helper(args: &[String]) -> Result<(), String> {
    let action = args
        .first()
        .map(String::as_str)
        .ok_or_else(|| "missing xdg-browser-helper action".to_string())?;
    if args.len() > 1 {
        return Err("unexpected arguments for xdg-browser-helper".to_string());
    }
    let path = mimeapps_path()?;
    match action {
        "query" => {
            let content = read_mimeapps(&path)?;
            let handlers = query_handlers(&content);
            let encoded = serde_json::to_string(&handlers)
                .map_err(|error| format!("failed to encode browser handlers: {error}"))?;
            println!("{encoded}");
        }
        "set" => {
            let content = read_mimeapps(&path)?;
            let updated = apply_managed_default(&content);
            write_mimeapps(&path, &updated)?;
        }
        "restore" => {
            let handlers: BTreeMap<String, Option<String>> =
                serde_json::from_reader(std::io::stdin().lock())
                    .map_err(|error| format!("invalid browser handler backup: {error}"))?;
            let content = read_mimeapps(&path)?;
            let updated = restore_handlers(&content, &handlers);
            write_mimeapps(&path, &updated)?;
        }
        other => {
            return Err(format!("unknown xdg-browser-helper action: {other}"));
        }
    }
    Ok(())
}

fn configure_helper_command(
    username: &str,
    uid: u32,
    gid: u32,
    home: &str,
    action: &str,
) -> Result<Command, String> {
    let executable = std::env::current_exe()
        .map_err(|error| format!("failed to locate guardian-agent executable: {error}"))?;
    let mut command = Command::new(executable);
    command
        .arg("--xdg-browser-helper")
        .arg(action)
        .env_clear()
        .env("HOME", home)
        .env("USER", username)
        .env("LOGNAME", username)
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .stdin(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            if libc::setgroups(0, std::ptr::null()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setgid(gid) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setuid(uid) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(command)
}

fn helper_error(action: &str, output: &std::process::Output) -> String {
    format!(
        "browser default helper '{action}' failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    )
}

fn query_handlers_for_user(
    username: &str,
    uid: u32,
    gid: u32,
    home: &str,
) -> Result<BTreeMap<String, Option<String>>, String> {
    let mut command = configure_helper_command(username, uid, gid, home, "query")?;
    let output = command
        .output()
        .map_err(|error| format!("failed to run browser default helper: {error}"))?;
    if !output.status.success() {
        return Err(helper_error("query", &output));
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("invalid browser default helper output: {error}"))
}

fn set_default_for_backup(backup: &BrowserDefaultBackup) -> Result<(), String> {
    let mut command = configure_helper_command(
        &backup.username,
        backup.uid,
        backup.gid,
        &backup.home,
        "set",
    )?;
    let output = command
        .output()
        .map_err(|error| format!("failed to run browser default helper: {error}"))?;
    if !output.status.success() {
        return Err(helper_error("set", &output));
    }
    Ok(())
}

fn restore_backup(backup: &BrowserDefaultBackup) -> Result<(), String> {
    let payload = serde_json::to_vec(&backup.handlers)
        .map_err(|error| format!("failed to encode browser handler backup: {error}"))?;
    let mut command = configure_helper_command(
        &backup.username,
        backup.uid,
        backup.gid,
        &backup.home,
        "restore",
    )?;
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| format!("failed to run browser default helper: {error}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&payload)
            .map_err(|error| format!("failed to send browser handler backup: {error}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|error| format!("failed to wait for browser default helper: {error}"))?;
    if !output.status.success() {
        return Err(helper_error("restore", &output));
    }
    Ok(())
}

fn backup_dir() -> PathBuf {
    PathBuf::from(BACKUP_DIR)
}

fn backup_path(uid: u32) -> PathBuf {
    backup_dir().join(format!("{uid}.json"))
}

fn write_backup(backup: &BrowserDefaultBackup) -> Result<(), String> {
    let dir = backup_dir();
    fs::create_dir_all(&dir)
        .map_err(|error| format!("failed to create {}: {error}", dir.display()))?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    let path = backup_path(backup.uid);
    let temp_path = dir.join(format!("{}.tmp", backup.uid));
    let encoded = serde_json::to_vec_pretty(backup)
        .map_err(|error| format!("failed to encode browser default backup: {error}"))?;
    fs::write(&temp_path, encoded)
        .map_err(|error| format!("failed to write {}: {error}", temp_path.display()))?;
    fs::set_permissions(&temp_path, fs::Permissions::from_mode(0o600))
        .map_err(|error| format!("failed to set permissions on {}: {error}", temp_path.display()))?;
    fs::rename(&temp_path, &path)
        .map_err(|error| format!("failed to install {}: {error}", path.display()))?;
    Ok(())
}

fn read_backup(path: &Path) -> Result<BrowserDefaultBackup, String> {
    let content = fs::read_to_string(path)
        .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
    serde_json::from_str(&content)
        .map_err(|error| format!("invalid browser default backup {}: {error}", path.display()))
}

fn existing_backup_files() -> Vec<(u32, PathBuf)> {
    let Ok(entries) = fs::read_dir(backup_dir()) else {
        return Vec::new();
    };
    let mut files = entries
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
                return None;
            }
            let uid = path.file_stem()?.to_str()?.parse::<u32>().ok()?;
            Some((uid, path))
        })
        .collect::<Vec<_>>();
    files.sort_by_key(|(uid, _)| *uid);
    files
}

/// Reconcile per-user XDG default-browser settings for isolated accounts.
///
/// `policies` contains `(username, uid, gid)` for accounts with direct network
/// isolation enabled. Errors are logged so they can never prevent network
/// enforcement itself from being applied.
pub fn reconcile(policies: &[(String, u32, u32)]) {
    let desired = policies
        .iter()
        .map(|(_, uid, _)| *uid)
        .collect::<std::collections::HashSet<_>>();

    for (uid, path) in existing_backup_files() {
        if desired.contains(&uid) {
            continue;
        }
        match read_backup(&path) {
            Ok(backup) => match restore_backup(&backup) {
                Ok(()) => {
                    if let Err(error) = fs::remove_file(&path) {
                        eprintln!(
                            "browser_default: restored defaults for uid {} but failed to remove {}: {}",
                            uid,
                            path.display(),
                            error
                        );
                    }
                }
                Err(error) => {
                    eprintln!(
                        "browser_default: failed to restore default browser for uid {}: {}",
                        uid, error
                    );
                }
            },
            Err(error) => {
                eprintln!("browser_default: {error}");
            }
        }
    }

    for (username, uid, gid) in policies {
        let Some(user) = users::get_user_by_name(username) else {
            eprintln!(
                "browser_default: cannot configure default browser for '{}': account no longer exists",
                username
            );
            continue;
        };
        let home = user.home_dir().to_string_lossy().into_owned();
        let path = backup_path(*uid);
        let backup = if path.exists() {
            match read_backup(&path) {
                Ok(backup) => backup,
                Err(error) => {
                    eprintln!("browser_default: {error}");
                    continue;
                }
            }
        } else {
            let handlers = match query_handlers_for_user(username, *uid, *gid, &home) {
                Ok(handlers) => handlers,
                Err(error) => {
                    eprintln!(
                        "browser_default: failed to read existing default browser for '{}': {}",
                        username, error
                    );
                    continue;
                }
            };
            let backup = BrowserDefaultBackup {
                username: username.clone(),
                uid: *uid,
                gid: *gid,
                home,
                handlers,
            };
            if let Err(error) = write_backup(&backup) {
                eprintln!(
                    "browser_default: failed to save default browser backup for '{}': {}",
                    username, error
                );
                continue;
            }
            backup
        };

        if let Err(error) = set_default_for_backup(&backup) {
            eprintln!(
                "browser_default: failed to set managed browser as default for '{}': {}",
                username, error
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sets_managed_handler_and_preserves_other_entries() {
        let original = "# custom\n[Default Applications]\nx-scheme-handler/https=firefox.desktop\n";
        let updated = apply_managed_default(original);
        assert!(updated.starts_with("# custom\n[Default Applications]\n"));
        assert!(updated.contains("x-scheme-handler/http=guardian-browser.desktop"));
        assert!(updated.contains("x-scheme-handler/https=guardian-browser.desktop"));
        assert!(updated.contains("text/html=guardian-browser.desktop"));
        assert!(updated.contains("application/xhtml+xml=guardian-browser.desktop"));
        assert!(!updated.contains("firefox.desktop"));
    }

    #[test]
    fn creates_default_section_when_missing() {
        let original = "[Added Associations]\ntext/plain=editor.desktop;\n";
        let updated = apply_managed_default(original);
        assert!(updated.contains("[Added Associations]\ntext/plain=editor.desktop;\n"));
        assert!(updated.contains("[Default Applications]"));
        assert!(updated.contains("x-scheme-handler/http=guardian-browser.desktop"));
    }

    #[test]
    fn queries_previous_handlers_and_restores_only_managed_entries() {
        let original = "[Default Applications]\nx-scheme-handler/http=firefox.desktop\nx-scheme-handler/https=firefox.desktop\ntext/html=firefox.desktop\napplication/xhtml+xml=firefox.desktop\n";
        let previous = query_handlers(original);
        assert_eq!(
            previous.get("x-scheme-handler/http"),
            Some(&Some("firefox.desktop".to_string()))
        );
        let managed = apply_managed_default(original);
        assert!(managed.contains("x-scheme-handler/http=guardian-browser.desktop"));
        let restored = restore_handlers(&managed, &previous);
        assert_eq!(restored, original);
    }

    #[test]
    fn restore_removes_absent_previous_handlers_and_keeps_user_changes() {
        let previous = BTreeMap::from([
            ("x-scheme-handler/http".to_string(), None),
            ("x-scheme-handler/https".to_string(), Some("firefox.desktop".to_string())),
        ]);
        let content = "[Default Applications]\nx-scheme-handler/http=guardian-browser.desktop\nx-scheme-handler/https=chromium.desktop\n";
        let restored = restore_handlers(content, &previous);
        assert!(!restored.contains("x-scheme-handler/http="));
        assert!(restored.contains("x-scheme-handler/https=chromium.desktop"));
    }

    #[test]
    fn duplicate_default_entries_are_collapsed() {
        let content = "[Default Applications]\nx-scheme-handler/http=first\nx-scheme-handler/http=second\n";
        let updated = apply_managed_default(content);
        assert_eq!(updated.matches("x-scheme-handler/http=").count(), 1);
        assert!(updated.contains("x-scheme-handler/http=guardian-browser.desktop"));
    }
}
