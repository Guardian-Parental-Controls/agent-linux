use std::fs::File;
use std::io::Read;
use std::path::Path;
use users::os::unix::UserExt;

const SHELLS: &[&str] = &[
    "/bin/sh",
    "/usr/bin/sh",
    "/bin/bash",
    "/usr/bin/bash",
    "/usr/bin/zsh",
    "/usr/bin/fish",
    "/usr/bin/dash",
];

const TERMINAL_EMULATORS: &[&str] = &[
    "/usr/bin/konsole",
    "/usr/bin/gnome-terminal",
    "/usr/bin/xfce4-terminal",
    "/usr/bin/xterm",
    "/usr/bin/alacritty",
    "/usr/bin/kitty",
    "/usr/bin/wezterm",
    "/usr/bin/tilix",
    "/usr/bin/qterminal",
    "/usr/bin/terminator",
    "/usr/bin/x-terminal-emulator",
];

pub fn is_terminal_blocked(exe_path: &str, argv: &[String]) -> bool {
    let normalized = normalize_path(exe_path);

    // Unconditionally block terminal emulators
    if TERMINAL_EMULATORS
        .iter()
        .any(|candidate| normalized == *candidate)
    {
        return true;
    }

    // Check if it's a shell
    let is_shell = SHELLS.iter().any(|candidate| normalized == *candidate);
    if !is_shell {
        return false;
    }

    // A shell is considered interactive if it is not executing a script or command.
    // Check if any argument is "-c" or similar command-exec flags
    let has_cmd_flag = argv
        .iter()
        .skip(1)
        .any(|arg| arg == "-c" || arg == "--code");
    if has_cmd_flag {
        return false;
    }

    // Check if there is any positional argument (does not start with "-")
    let has_script_file = argv.iter().skip(1).any(|arg| !arg.starts_with('-'));
    if has_script_file {
        return false;
    }

    true
}

fn normalize_path(path: &str) -> String {
    path.trim().to_string()
}

fn path_without_deleted_suffix(path: &str) -> &str {
    path.strip_suffix(" (deleted)").unwrap_or(path)
}

fn read_magic(path: &str, len: usize) -> Option<Vec<u8>> {
    let clean = path_without_deleted_suffix(path);
    let mut file = File::open(Path::new(clean)).ok()?;
    let mut bytes = vec![0u8; len];
    let read = file.read(&mut bytes).ok()?;
    bytes.truncate(read);
    Some(bytes)
}

/// AppImages are ELF executables with an "AI\x01" or "AI\x02" signature at
/// offset 8. Keep an extension fallback for unreadable files and launchers.
pub fn has_appimage_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 11 && (&bytes[8..11] == b"AI\x01" || &bytes[8..11] == b"AI\x02")
}

pub fn is_appimage(exe_path: &str) -> bool {
    let clean = path_without_deleted_suffix(exe_path);
    if let Some(bytes) = read_magic(clean, 11)
        && has_appimage_magic(&bytes)
    {
        return true;
    }
    clean.to_ascii_lowercase().ends_with(".appimage")
}

pub fn is_elf_executable(exe_path: &str) -> bool {
    read_magic(exe_path, 4).is_some_and(|bytes| bytes == b"\x7fELF")
}

/// Classify user-controlled / removable executables as portable applications.
/// Package-managed locations and installed compatibility runtimes stay usable.
pub fn is_portable_path(path: &str, home_dir: Option<&str>) -> bool {
    let clean = path_without_deleted_suffix(path).trim();
    if clean.is_empty() || !clean.starts_with('/') {
        return false;
    }

    if let Some(home) = home_dir {
        let home = home.trim_end_matches('/');
        if !home.is_empty()
            && clean.starts_with(&format!("{home}/"))
        {
            let relative = &clean[home.len() + 1..];
            const INSTALLED_APP_RELATIVE_PREFIXES: &[&str] = &[
                ".local/share/Steam",
                ".steam",
                ".var/app",
                "snap",
                ".local/share/flatpak",
            ];
            if INSTALLED_APP_RELATIVE_PREFIXES.iter().any(|prefix| {
                relative == *prefix || relative.starts_with(&format!("{prefix}/"))
            }) {
                return false;
            }
            return true;
        }
    }

    const PORTABLE_ROOTS: &[&str] = &[
        "/tmp/",
        "/var/tmp/",
        "/dev/shm/",
        "/media/",
        "/run/media/",
        "/mnt/",
    ];
    if PORTABLE_ROOTS.iter().any(|root| clean.starts_with(root)) {
        return true;
    }

    const SYSTEM_ROOTS: &[&str] = &[
        "/usr/",
        "/bin/",
        "/sbin/",
        "/lib/",
        "/lib64/",
        "/opt/",
        "/snap/",
        "/var/lib/flatpak/",
        "/var/lib/snapd/",
    ];
    !SYSTEM_ROOTS.iter().any(|root| clean.starts_with(root))
}

pub fn is_portable_application(
    username: &str,
    exe_path: &str,
    _argv: &[String],
) -> bool {
    if !is_elf_executable(exe_path) || is_appimage(exe_path) {
        return false;
    }
    let home_dir = users::get_user_by_name(username)
        .map(|user| user.home_dir().to_string_lossy().into_owned());
    is_portable_path(exe_path, home_dir.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_common_shells() {
        // Interactive shell (no args or options only) should be blocked
        assert!(is_terminal_blocked("/usr/bin/bash", &[]));
        assert!(is_terminal_blocked("/bin/sh", &["/bin/sh".to_string()]));
        assert!(is_terminal_blocked(
            "/bin/sh",
            &["/bin/sh".to_string(), "-i".to_string()]
        ));

        // Non-interactive command/script executions should NOT be blocked
        assert!(!is_terminal_blocked(
            "/usr/bin/bash",
            &[
                "bash".to_string(),
                "-c".to_string(),
                "echo hello".to_string()
            ]
        ));
        assert!(!is_terminal_blocked(
            "/bin/sh",
            &["sh".to_string(), "/home/user/script.sh".to_string()]
        ));
    }

    #[test]
    fn detects_terminal_emulators() {
        // Terminal emulators should be blocked unconditionally
        assert!(is_terminal_blocked("/usr/bin/konsole", &[]));
        assert!(is_terminal_blocked(
            "/usr/bin/konsole",
            &["konsole".to_string(), "-e".to_string(), "htop".to_string()]
        ));

        // Regular applications should NOT be blocked
        assert!(!is_terminal_blocked("/usr/bin/firefox", &[]));
    }

    #[test]
    fn detects_appimage_magic_and_extension() {
        assert!(has_appimage_magic(b"\x7fELF\x02\x01\x01\x00AI\x02rest"));
        assert!(has_appimage_magic(b"\x7fELF\x02\x01\x01\x00AI\x01rest"));
        assert!(!has_appimage_magic(b"\x7fELF\x02\x01\x01\x00XX\x02rest"));
        assert!(is_appimage("/home/alice/Downloads/tool.AppImage"));
    }

    #[test]
    fn classifies_portable_paths_without_blocking_installed_apps() {
        let home = Some("/home/alice");
        assert!(is_portable_path("/home/alice/Downloads/game/run", home));
        assert!(is_portable_path("/tmp/extracted/app", home));
        assert!(is_portable_path("/media/usb/portable", home));
        assert!(is_portable_path("/home/alice/.local/bin/tool", home));
        assert!(!is_portable_path("/usr/bin/firefox", home));
        assert!(!is_portable_path("/opt/app/bin/run", home));
        assert!(!is_portable_path(
            "/home/alice/.var/app/org.videolan.VLC/run",
            home,
        ));
        assert!(!is_portable_path(
            "/home/alice/.local/share/Steam/steamapps/common/Game/game",
            home,
        ));
    }
}
