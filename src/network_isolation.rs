//! Default-deny network isolation, managed egress proxy, and managed-browser launch.
//!
//! Protected Linux accounts lose direct IPv4/IPv6 network access. The only
//! network path available is a local loopback HTTP proxy restricted to standard
//! web ports (80/443) and public destinations, and only a managed browser
//! launched into the per-account `guardian-browser-<uid>` cgroup may reach that
//! proxy.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use users::os::unix::UserExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::firewall::{self, NetworkFirewallPolicy};

const PROXY_PORT: u16 = 31280;
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const MAX_PROXY_HEAD_BYTES: usize = 64 * 1024;
const ALLOWED_ENV_KEYS: &[&str] = &[
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_TYPE",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserNetworkPolicy {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub direct_network_access_disabled: bool,
    pub smb_access_disabled: bool,
}

struct ProxyEntry {
    username: String,
    addr: SocketAddr,
    task: JoinHandle<()>,
}

#[derive(Default)]
struct IsolationState {
    isolated_uids: HashSet<u32>,
    proxies: HashMap<u32, ProxyEntry>,
    network_control_active: bool,
    network_cleanup_checked: bool,
}

static ISOLATION_STATE: OnceLock<Mutex<IsolationState>> = OnceLock::new();

fn isolation_state() -> &'static Mutex<IsolationState> {
    ISOLATION_STATE.get_or_init(|| Mutex::new(IsolationState::default()))
}

/// Reconciler for all mapped Linux accounts. Called from the device policy
/// runtime after every sync/unenroll and before reporting success to the server.
pub fn reconcile(policies: &[UserNetworkPolicy]) -> Result<(), String> {
    let mut state = isolation_state()
        .lock()
        .map_err(|_| "network isolation state lock poisoned".to_string())?;

    let fw_policies = policies
        .iter()
        .filter(|policy| {
            policy.direct_network_access_disabled || policy.smb_access_disabled
        })
        .map(|policy| NetworkFirewallPolicy {
            uid: policy.uid,
            direct_network_access_disabled: policy.direct_network_access_disabled,
            smb_access_disabled: policy.smb_access_disabled,
            proxy_ip: policy
                .direct_network_access_disabled
                .then(|| proxy_ip_for_uid(policy.uid)),
            proxy_port: PROXY_PORT,
        })
        .collect::<Vec<_>>();

    let desired_isolated = policies
        .iter()
        .filter(|policy| policy.direct_network_access_disabled)
        .map(|policy| policy.uid)
        .collect::<HashSet<_>>();

    // nftables resolves the cgroupv2 path when a rule is created. The
    // directories are owned by root and kept stable across browser launches.
    for policy in policies
        .iter()
        .filter(|policy| policy.direct_network_access_disabled)
    {
        ensure_browser_cgroup(policy.uid)?;
    }

    if fw_policies.is_empty() {
        if state.network_control_active {
            firewall::cleanup_network_control()?;
            state.network_control_active = false;
            state.network_cleanup_checked = true;
        } else if !state.network_cleanup_checked {
            match firewall::cleanup_network_control() {
                Ok(()) => state.network_cleanup_checked = true,
                Err(error) => {
                    eprintln!(
                        "network_isolation: best-effort cleanup of stale rules failed: {}",
                        error
                    );
                }
            }
        }
    } else {
        firewall::reconcile_network_control(&fw_policies)?;
        state.network_control_active = true;
        state.network_cleanup_checked = false;
    }

    let previous_isolated = state.isolated_uids.clone();
    let removed = previous_isolated
        .difference(&desired_isolated)
        .copied()
        .collect::<Vec<_>>();
    for uid in removed {
        apply_user_slice_isolation(uid, false)?;
        state.isolated_uids.remove(&uid);
        cleanup_browser_cgroup(uid);
    }

    for policy in policies
        .iter()
        .filter(|policy| policy.direct_network_access_disabled)
    {
        state.isolated_uids.insert(policy.uid);
        apply_user_slice_isolation(policy.uid, true)?;
    }

    // Stop proxies that are no longer required before starting new ones.
    let obsolete_uids = state
        .proxies
        .keys()
        .filter(|uid| !desired_isolated.contains(uid))
        .copied()
        .collect::<Vec<_>>();
    for uid in obsolete_uids {
        if let Some(entry) = state.proxies.remove(&uid) {
            entry.task.abort();
        }
    }

    for policy in policies
        .iter()
        .filter(|policy| policy.direct_network_access_disabled)
    {
        let needs_restart = state
            .proxies
            .get(&policy.uid)
            .is_some_and(|entry| entry.username != policy.username);
        if needs_restart {
            if let Some(entry) = state.proxies.remove(&policy.uid) {
                entry.task.abort();
            }
        }
        if !state.proxies.contains_key(&policy.uid) {
            let entry = start_proxy(&policy.username, policy.uid)?;
            state.proxies.insert(policy.uid, entry);
        }
    }

    let browser_default_policies = policies
        .iter()
        .filter(|policy| policy.direct_network_access_disabled)
        .map(|policy| (policy.username.clone(), policy.uid, policy.gid))
        .collect::<Vec<_>>();
    crate::browser_default::reconcile(&browser_default_policies);

    state.isolated_uids = desired_isolated;
    Ok(())
}

pub fn clear() -> Result<(), String> {
    reconcile(&[])
}

pub fn proxy_ip_for_uid(uid: u32) -> Ipv4Addr {
    Ipv4Addr::new(127, 64, ((uid >> 8) & 0xff) as u8, (uid & 0xff) as u8)
}

pub fn proxy_addr_for_uid(uid: u32) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(proxy_ip_for_uid(uid)), PROXY_PORT)
}

pub fn proxy_url(uid: u32) -> Option<String> {
    let state = isolation_state().lock().ok()?;
    let entry = state.proxies.get(&uid)?;
    Some(format!("http://{}", entry.addr))
}

pub fn is_proxy_running(uid: u32) -> bool {
    isolation_state()
        .lock()
        .map(|state| state.proxies.contains_key(&uid))
        .unwrap_or(false)
}

fn start_proxy(username: &str, uid: u32) -> Result<ProxyEntry, String> {
    let addr = proxy_addr_for_uid(uid);
    let std_listener = StdTcpListener::bind(addr)
        .map_err(|error| format!("failed to bind Guardian egress proxy on {addr}: {error}"))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|error| format!("failed to configure Guardian egress proxy listener: {error}"))?;
    let listener = TcpListener::from_std(std_listener)
        .map_err(|error| format!("failed to register Guardian egress proxy listener: {error}"))?;

    let handle = tokio::runtime::Handle::try_current()
        .map_err(|_| "network isolation requires an active async runtime".to_string())?;
    let proxy_username = username.to_string();
    let task = handle.spawn(async move {
        run_proxy_listener(listener, proxy_username).await;
    });

    println!(
        "network_isolation: egress proxy for '{}' listening on {}",
        username, addr
    );
    Ok(ProxyEntry {
        username: username.to_string(),
        addr,
        task,
    })
}

async fn run_proxy_listener(listener: TcpListener, username: String) {
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let username = username.clone();
                tokio::spawn(async move {
                    if let Err(error) = handle_proxy_client(stream, &username).await {
                        eprintln!(
                            "network_isolation: proxy request for '{}' rejected: {}",
                            username, error
                        );
                    }
                });
            }
            Err(error) => {
                eprintln!("network_isolation: proxy accept error: {}", error);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ProxyTarget {
    Connect { host: String, port: u16 },
    Http { host: String, port: u16, path: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedProxyRequest {
    method: String,
    version: String,
    target: ProxyTarget,
    headers: Vec<String>,
}

impl ParsedProxyRequest {
    fn host(&self) -> &str {
        match &self.target {
            ProxyTarget::Connect { host, .. } | ProxyTarget::Http { host, .. } => host,
        }
    }
}

async fn handle_proxy_client(mut client: TcpStream, username: &str) -> Result<(), String> {
    let (head_bytes, leftover) = match read_request_head(&mut client).await {
        Ok(result) => result,
        Err(error) => {
            let _ = write_proxy_error(&mut client, 400, "Bad Request").await;
            return Err(error);
        }
    };
    let head = String::from_utf8(head_bytes)
        .map_err(|_| "proxy request headers are not valid UTF-8".to_string())?;
    let parsed = match parse_proxy_request(&head) {
        Ok(parsed) => parsed,
        Err(error) => {
            let _ = write_proxy_error(&mut client, 400, "Bad Request").await;
            return Err(error);
        }
    };

    let host = parsed.host().to_string();
    if !crate::domain_policy::is_domain_permitted_for_username(username, &host).await {
        let _ = write_proxy_error(&mut client, 403, "Blocked").await;
        return Err(format!("domain '{}' is blocked for '{}'", host, username));
    }

    let (port, connect_mode, path) = match &parsed.target {
        ProxyTarget::Connect { port, .. } => (*port, true, String::new()),
        ProxyTarget::Http { port, path, .. } => (*port, false, path.clone()),
    };

    let mut upstream = match resolve_public_target(&host, port).await {
        Ok(stream) => stream,
        Err(error) => {
            let _ = write_proxy_error(&mut client, 403, "Blocked").await;
            return Err(error);
        }
    };

    if connect_mode {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|error| format!("failed to write CONNECT response: {error}"))?;
    } else {
        let request = rebuild_origin_request(&parsed, &path)?;
        upstream
            .write_all(request.as_bytes())
            .await
            .map_err(|error| format!("failed to write origin request: {error}"))?;
    }

    if !leftover.is_empty() {
        upstream
            .write_all(&leftover)
            .await
            .map_err(|error| format!("failed to forward buffered request bytes: {error}"))?;
    }

    tokio::io::copy_bidirectional(&mut client, &mut upstream)
        .await
        .map_err(|error| format!("proxy tunnel failed: {error}"))?;
    Ok(())
}

async fn read_request_head(stream: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut buffer = Vec::with_capacity(4096);
    loop {
        if buffer.len() >= MAX_PROXY_HEAD_BYTES {
            return Err("proxy request headers too large".to_string());
        }
        let mut chunk = [0u8; 2048];
        let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut chunk))
            .await
            .map_err(|_| "timed out reading proxy request".to_string())?
            .map_err(|error| format!("failed to read proxy request: {error}"))?;
        if read == 0 {
            return Err("connection closed before proxy request headers".to_string());
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(index) = find_header_end(&buffer) {
            let head = buffer[..index].to_vec();
            let leftover = buffer[index + 4..].to_vec();
            return Ok((head, leftover));
        }
    }
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
}

async fn write_proxy_error(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
) -> Result<(), String> {
    let body = format!("Guardian proxy: {}", reason);
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        reason,
        body.len(),
        body
    );
    stream
        .write_all(response.as_bytes())
        .await
        .map_err(|error| format!("failed to write proxy error response: {error}"))
}

fn parse_proxy_request(head: &str) -> Result<ParsedProxyRequest, String> {
    let mut lines = head.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| "missing proxy request line".to_string())?;
    let parts = request_line.split_whitespace().collect::<Vec<_>>();
    if parts.len() != 3 {
        return Err("malformed proxy request line".to_string());
    }
    let method = parts[0].to_string();
    if method.is_empty()
        || method.len() > 16
        || !method.chars().all(|c| c.is_ascii_uppercase())
    {
        return Err("unsupported proxy method".to_string());
    }
    let version = parts[2].to_string();
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err("unsupported proxy HTTP version".to_string());
    }

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.contains('\0')
            || line.len() > 8192
            || line.chars().any(|c| c.is_control() && c != '\t')
            || !line.contains(':')
        {
            return Err("malformed proxy request header".to_string());
        }
        headers.push(line.to_string());
    }

    let target = if method == "CONNECT" {
        let (host, port) = split_host_port(parts[1], None)?;
        if port != 443 {
            return Err("CONNECT is only allowed to port 443".to_string());
        }
        ProxyTarget::Connect { host, port }
    } else {
        if method == "PRI" {
            return Err("HTTP/2 cleartext proxy requests are not supported".to_string());
        }
        let target = parts[1];
        if target.len() < 8 || !target[..7].eq_ignore_ascii_case("http://") {
            return Err("proxy requests must use absolute http:// URLs".to_string());
        }
        if target.chars().any(|c| c.is_control() || c.is_whitespace() || c == '#') {
            return Err("invalid proxy target URL".to_string());
        }
        let rest = &target[7..];
        let (authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], rest[index..].to_string()),
            None => (rest, "/".to_string()),
        };
        if authority.is_empty() || authority.contains('@') || authority.contains('?') {
            return Err("proxy target authority is invalid".to_string());
        }
        let (host, port) = split_host_port(authority, Some(80))?;
        if port != 80 {
            return Err("plain HTTP proxy requests are only allowed to port 80".to_string());
        }
        ProxyTarget::Http { host, port, path }
    };

    Ok(ParsedProxyRequest {
        method,
        version,
        target,
        headers,
    })
}

fn split_host_port(authority: &str, default_port: Option<u16>) -> Result<(String, u16), String> {
    if authority.is_empty()
        || authority.contains('[')
        || authority.contains(']')
        || authority.contains('/')
        || authority.contains('@')
    {
        return Err("proxy target authority is invalid".to_string());
    }
    let (raw_host, port) = match authority.rsplit_once(':') {
        Some((host, port_text)) => {
            if host.contains(':') {
                return Err("IPv6 literal proxy targets are not allowed".to_string());
            }
            let port = port_text
                .parse::<u16>()
                .map_err(|_| "proxy target port is invalid".to_string())?;
            (host, port)
        }
        None => (
            authority,
            default_port.ok_or_else(|| "proxy target port is required".to_string())?,
        ),
    };
    let host = validate_public_hostname(raw_host)?;
    Ok((host, port))
}

fn validate_public_hostname(host: &str) -> Result<String, String> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("proxy target hostname is invalid".to_string());
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return Err("IP literal proxy targets are not allowed".to_string());
    }
    if !trimmed.is_ascii() {
        return Err("proxy target hostname must be ASCII/punycode".to_string());
    }
    let normalized = trimmed.to_ascii_lowercase();
    let labels = normalized.split('.').collect::<Vec<_>>();
    if labels.len() < 2 {
        return Err("proxy target hostname must be fully qualified".to_string());
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err("proxy target hostname label is invalid".to_string());
        }
        if label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err("proxy target hostname label is invalid".to_string());
        }
    }
    let blocked_suffixes = [
        ".local",
        ".localhost",
        ".localdomain",
        ".internal",
        ".lan",
        ".home",
        ".arpa",
        ".invalid",
        ".test",
    ];
    if normalized == "localhost"
        || blocked_suffixes
            .iter()
            .any(|suffix| normalized.ends_with(suffix))
    {
        return Err("local or private hostnames are not allowed".to_string());
    }
    Ok(normalized)
}

fn rebuild_origin_request(request: &ParsedProxyRequest, path: &str) -> Result<String, String> {
    let ProxyTarget::Http { host, port, .. } = &request.target else {
        return Err("cannot build origin request for CONNECT".to_string());
    };
    let host_header = if *port == 80 {
        host.clone()
    } else {
        format!("{}:{}", host, port)
    };

    let mut connection_tokens = HashSet::new();
    for header in &request.headers {
        let Some((name, value)) = header.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("connection") {
            for token in value.split(',') {
                connection_tokens.insert(token.trim().to_ascii_lowercase());
            }
        }
    }
    let mut output = format!(
        "{} {} {}\r\nHost: {}\r\nConnection: close\r\n",
        request.method, path, request.version, host_header
    );
    for header in &request.headers {
        let Some((name, _value)) = header.split_once(':') else {
            continue;
        };
        let lower = name.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "proxy-connection"
                | "proxy-authorization"
                | "connection"
                | "keep-alive"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
        ) || connection_tokens.contains(&lower)
        {
            continue;
        }
        output.push_str(header);
        output.push_str("\r\n");
    }
    output.push_str("\r\n");
    Ok(output)
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_multicast()
                || ip.is_unspecified()
                || ip.is_documentation()
                || octets[0] == 0
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 198
                    && (octets[1] == 18 || octets[1] == 19))
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                || octets[0] >= 240)
        }
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(mapped));
            }
            let segments = ip.segments();
            if ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
            {
                return false;
            }
            if (segments[0] & 0xe000) != 0x2000 {
                return false;
            }
            // Documentation, Teredo, and discarding prefixes are not general web destinations.
            if (segments[0] == 0x2001 && segments[1] == 0x0db8)
                || (segments[0] == 0x2001 && segments[1] == 0x0000)
                || (segments[0] == 0x0100 && segments[1] == 0
                    && segments[2] == 0 && segments[3] == 0)
            {
                return false;
            }
            true
        }
    }
}

fn select_public_resolved_addresses(
    addresses: Vec<SocketAddr>,
    host: &str,
) -> Result<Vec<SocketAddr>, String> {
    if addresses.is_empty() {
        return Err(format!("domain '{}' did not resolve", host));
    }
    let mut public = Vec::new();
    for address in addresses {
        if !is_public_ip(address.ip()) {
            return Err(format!(
                "domain '{}' resolves to a private or local address",
                host
            ));
        }
        public.push(address);
    }
    Ok(public)
}

async fn resolve_public_target(host: &str, port: u16) -> Result<TcpStream, String> {
    let addresses = tokio::time::timeout(Duration::from_secs(10), tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| format!("DNS lookup timed out for '{}'", host))?
        .map_err(|error| format!("DNS lookup failed for '{}': {}", host, error))?
        .collect::<Vec<_>>();
    let public = select_public_resolved_addresses(addresses, host)?;
    let mut last_error = None;
    for address in public {
        match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => last_error = Some(error.to_string()),
            Err(_) => last_error = Some("connection timed out".to_string()),
        }
    }
    Err(format!(
        "failed to connect to '{}': {}",
        host,
        last_error.unwrap_or_else(|| "no public address available".to_string())
    ))
}

fn browser_cgroup_path(uid: u32) -> PathBuf {
    Path::new(CGROUP_ROOT).join(firewall::browser_cgroup_name(uid))
}

fn ensure_browser_cgroup(uid: u32) -> Result<(), String> {
    if !Path::new(CGROUP_ROOT).join("cgroup.controllers").is_file() {
        return Err(
            "cgroup v2 (unified hierarchy at /sys/fs/cgroup) is required for managed browser isolation"
                .to_string(),
        );
    }
    let path = browser_cgroup_path(uid);
    fs::create_dir_all(&path).map_err(|error| {
        format!(
            "failed to create managed browser cgroup {}: {}",
            path.display(),
            error
        )
    })?;
    if !path.join("cgroup.procs").is_file() {
        return Err(format!(
            "managed browser cgroup {} is missing cgroup.procs",
            path.display()
        ));
    }
    Ok(())
}

fn cleanup_browser_cgroup(uid: u32) {
    let path = browser_cgroup_path(uid);
    let _ = fs::remove_dir(&path);
}

fn apply_user_slice_isolation(uid: u32, enabled: bool) -> Result<(), String> {
    let unit = format!("user-{}.slice", uid);
    let unit_dir = format!("/etc/systemd/system/{}.d", unit);
    let dropin = format!("{}/50-guardian-network.conf", unit_dir);
    let mut changed = false;

    if enabled {
        let content = "[Slice]\nIPAddressDeny=any\n";
        if fs::read_to_string(&dropin).ok().as_deref() != Some(content) {
            fs::create_dir_all(&unit_dir)
                .map_err(|error| format!("failed to create {}: {}", unit_dir, error))?;
            write_root_file(&dropin, content, 0o644)?;
            changed = true;
        }
    } else if Path::new(&dropin).exists() {
        fs::remove_file(&dropin)
            .map_err(|error| format!("failed to remove {}: {}", dropin, error))?;
        let _ = fs::remove_dir(&unit_dir);
        changed = true;
    }

    if changed {
        run_systemctl(&["daemon-reload"])?;
    }

    let load_state = Command::new("systemctl")
        .args(["show", "-p", "LoadState", "--value", &unit])
        .output()
        .map_err(|error| format!("failed to inspect systemd unit {}: {}", unit, error))?;
    let state_text = String::from_utf8_lossy(&load_state.stdout).trim().to_string();
    if load_state.status.success() && state_text == "loaded" {
        let property = if enabled {
            "IPAddressDeny=any"
        } else {
            "IPAddressDeny="
        };
        run_systemctl(&["set-property", "--runtime", &unit, property])?;
    }
    Ok(())
}

fn write_root_file(path: &str, content: &str, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = Path::new(path).parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("failed to create {}: {}", parent.display(), error))?;
    }
    let temp_path = format!("{}.guardian.tmp", path);
    fs::write(&temp_path, content)
        .map_err(|error| format!("failed to write {}: {}", temp_path, error))?;
    fs::set_permissions(&temp_path, fs::Permissions::from_mode(mode))
        .map_err(|error| format!("failed to set permissions on {}: {}", temp_path, error))?;
    fs::rename(&temp_path, path)
        .map_err(|error| format!("failed to install {}: {}", path, error))?;
    Ok(())
}

fn run_systemctl(args: &[&str]) -> Result<(), String> {
    let output = Command::new("systemctl")
        .args(args)
        .output()
        .map_err(|error| format!("failed to run systemctl {}: {}", args.join(" "), error))?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "systemctl {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

fn find_browser_binary() -> Result<String, String> {
    if let Ok(override_path) = std::env::var("GUARDIAN_BROWSER_BINARY") {
        let trimmed = override_path.trim();
        if !trimmed.is_empty() && Path::new(trimmed).is_file() {
            return Ok(trimmed.to_string());
        }
    }
    let candidates = [
        "/usr/bin/google-chrome-stable",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/brave-browser",
        "/usr/bin/brave",
        "/usr/bin/microsoft-edge-stable",
        "/opt/google/chrome/google-chrome",
    ];
    for candidate in candidates {
        if !Path::new(candidate).is_file() {
            continue;
        }
        let resolved = fs::canonicalize(candidate).unwrap_or_else(|_| candidate.into());
        if resolved.starts_with("/snap") {
            continue;
        }
        let overridden = fs::read_to_string(&resolved)
            .ok()
            .is_some_and(|content| content.contains("/snap/"));
        if !overridden {
            return Ok(resolved.to_string_lossy().into_owned());
        }
    }
    Err("no supported managed browser (Chrome, Chromium, Brave, or Edge) was found".to_string())
}

fn validate_browser_url(raw_url: &str) -> Result<String, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("Managed browser URLs must be a single http(s) or file URL".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("file://"))
    {
        return Err("Managed browser URLs must use http://, https://, or file://".to_string());
    }
    Ok(trimmed.to_string())
}

fn configure_browser_command(
    command: &mut Command,
    username: &str,
    home: &str,
    env: Option<&HashMap<String, String>>,
) {
    command.env_clear();
    command
        .env("HOME", home)
        .env("USER", username)
        .env("LOGNAME", username)
        .env("PATH", "/usr/local/bin:/usr/bin:/bin");
    let allowed_env = env
        .into_iter()
        .flat_map(|values| values.iter())
        .filter(|(key, _)| ALLOWED_ENV_KEYS.contains(&key.as_str()));
    for (key, value) in allowed_env {
        if value.len() <= 4096
            && !value.chars().any(|c| c.is_control())
            && !value.contains('\0')
        {
            command.env(key, value);
        }
    }
}

unsafe fn drop_privileges_to(uid: u32, gid: u32) -> std::io::Result<()> {
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::setgid(gid) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::setuid(uid) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn spawn_browser_process(mut command: Command) -> Result<(), String> {
    let mut child = command
        .spawn()
        .map_err(|error| format!("failed to launch browser: {}", error))?;
    std::thread::Builder::new()
        .name("guardian-browser-reaper".to_string())
        .spawn(move || {
            let _ = child.wait();
        })
        .map_err(|error| format!("failed to start browser reaper: {}", error))?;
    Ok(())
}

/// Launch a browser directly in the root-owned per-account cgroup, dropping
/// to the child UID only after the cgroup move. nftables permits that cgroup
/// to reach only the account's local proxy address and port.
///
/// For accounts that are not under direct network isolation this acts as a
/// normal launcher for the installed browser, so the installed desktop entry
/// remains useful for parents and other unrestricted accounts.
pub async fn launch_managed_browser(
    username: &str,
    url: Option<&str>,
    env: Option<&HashMap<String, String>>,
) -> Result<(), String> {
    let network_policy = crate::linux_device_policy::user_network_policy(username).await;
    let isolated = network_policy
        .as_ref()
        .is_some_and(|policy| policy.direct_network_access_disabled);
    let user = users::get_user_by_name(username)
        .ok_or_else(|| "Linux account no longer exists".to_string())?;
    let uid = user.uid();
    let gid = user.primary_group_id();
    let home = user.home_dir().to_string_lossy().into_owned();
    let url = match url {
        Some(raw_url) => Some(validate_browser_url(raw_url)?),
        None => None,
    };
    let browser = find_browser_binary()?;

    if !isolated {
        let mut command = Command::new(&browser);
        configure_browser_command(&mut command, username, &home, env);
        command.stdin(Stdio::null());
        if let Some(url) = url {
            command.arg(url);
        }
        unsafe {
            command.pre_exec(move || drop_privileges_to(uid, gid));
        }
        return spawn_browser_process(command);
    }

    if !is_proxy_running(uid) {
        return Err("Guardian egress proxy is not running for this account".to_string());
    }
    ensure_browser_cgroup(uid)?;
    let proxy_url = format!("http://{}", proxy_addr_for_uid(uid));
    let cgroup_procs_path = browser_cgroup_path(uid).join("cgroup.procs");
    let cgroup_procs = CString::new(cgroup_procs_path.to_string_lossy().as_bytes())
        .map_err(|_| "managed browser cgroup path is invalid".to_string())?;

    let mut command = Command::new(&browser);
    configure_browser_command(&mut command, username, &home, env);
    command.stdin(Stdio::null());
    command.args([
        &format!("--user-data-dir={}/.config/guardian-browser", home),
        &format!("--proxy-server={}", proxy_url),
        "--proxy-bypass-list=<-loopback>",
        "--disable-quic",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--no-first-run",
        "--no-default-browser-check",
    ]);
    if let Some(url) = url {
        command.arg(url);
    }

    unsafe {
        command.pre_exec(move || {
            let fd = libc::open(cgroup_procs.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let written = libc::write(fd, b"0".as_ptr() as *const libc::c_void, 1);
            let write_error = if written == 1 {
                None
            } else if written < 0 {
                Some(std::io::Error::last_os_error())
            } else {
                Some(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "short write moving browser into its cgroup",
                ))
            };
            libc::close(fd);
            if let Some(error) = write_error {
                return Err(error);
            }
            drop_privileges_to(uid, gid)
        });
    }

    spawn_browser_process(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(value: &str) -> SocketAddr {
        value.parse().unwrap()
    }

    #[test]
    fn validates_managed_browser_urls() {
        assert_eq!(
            validate_browser_url(" https://example.com/path ").unwrap(),
            "https://example.com/path"
        );
        assert_eq!(
            validate_browser_url("file:///home/child/page.html").unwrap(),
            "file:///home/child/page.html"
        );
        for invalid in [
            "",
            "javascript:alert(1)",
            "mailto:user@example.com",
            "https://example.com with space",
            "https://example.com/\nnext",
        ] {
            assert!(validate_browser_url(invalid).is_err(), "expected reject: {invalid:?}");
        }
    }

    #[test]
    fn proxy_addresses_are_unique_per_uid() {
        assert_eq!(proxy_ip_for_uid(1000), Ipv4Addr::new(127, 64, 3, 232));
        assert_ne!(proxy_ip_for_uid(1000), proxy_ip_for_uid(1001));
        assert_eq!(proxy_addr_for_uid(1000).port(), PROXY_PORT);
    }

    #[test]
    fn parses_connect_request_only_for_port_443() {
        let parsed = parse_proxy_request(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Connection: keep-alive",
        )
        .unwrap();
        assert_eq!(parsed.method, "CONNECT");
        assert_eq!(parsed.host(), "example.com");
        assert!(parse_proxy_request("CONNECT example.com:445 HTTP/1.1").is_err());
    }

    #[test]
    fn parses_absolute_http_request_and_rewrites_headers() {
        let parsed = parse_proxy_request(
            "GET http://example.com/path?q=1 HTTP/1.1\r\nHost: wrong.example\r\nProxy-Authorization: secret\r\nX-Test: ok",
        )
        .unwrap();
        let request = rebuild_origin_request(&parsed, "/path?q=1").unwrap();
        assert!(request.starts_with("GET /path?q=1 HTTP/1.1\r\n"));
        assert!(request.contains("Host: example.com\r\n"));
        assert!(request.contains("X-Test: ok\r\n"));
        assert!(!request.contains("Proxy-Authorization"));
        assert!(request.contains("Connection: close"));
        assert!(parse_proxy_request("GET /relative HTTP/1.1").is_err());
        assert!(parse_proxy_request("GET http://example.com:8080/ HTTP/1.1").is_err());
    }

    #[test]
    fn rejects_local_hostnames_and_ip_literals() {
        assert!(validate_public_hostname("example.com").is_ok());
        for blocked in [
            "localhost",
            "printer.local",
            "router.lan",
            "intranet.internal",
            "example.com.",
        ] {
            if blocked == "example.com." {
                assert_eq!(validate_public_hostname(blocked).unwrap(), "example.com");
            } else {
                assert!(validate_public_hostname(blocked).is_err(), "{blocked}");
            }
        }
        for blocked in ["127.0.0.1", "8.8.8.8", "::1", "bad_host.com"] {
            assert!(validate_public_hostname(blocked).is_err(), "{blocked}");
        }
    }

    #[test]
    fn blocks_private_and_local_resolved_addresses() {
        for blocked in [
            "127.0.0.1:443",
            "10.0.0.1:443",
            "172.16.0.1:443",
            "192.168.1.1:443",
            "169.254.1.1:443",
            "[::1]:443",
            "[fe80::1]:443",
            "[fc00::1]:443",
            "[::ffff:127.0.0.1]:443",
        ] {
            assert!(!is_public_ip(addr(blocked).ip()), "{blocked}");
        }
        for public in ["8.8.8.8:443", "1.1.1.1:443", "[2001:4860:4860::8888]:443"] {
            assert!(is_public_ip(addr(public).ip()), "{public}");
        }
        assert!(
            select_public_resolved_addresses(
                vec![addr("93.184.216.34:443"), addr("10.0.0.5:443")],
                "example.com"
            )
            .is_err()
        );
        assert!(
            select_public_resolved_addresses(vec![addr("93.184.216.34:443")], "example.com")
                .is_ok()
        );
    }

    #[test]
    fn only_expected_environment_variables_are_forwarded() {
        assert!(ALLOWED_ENV_KEYS.contains(&"DISPLAY"));
        assert!(ALLOWED_ENV_KEYS.contains(&"WAYLAND_DISPLAY"));
        assert!(!ALLOWED_ENV_KEYS.contains(&"LD_PRELOAD"));
    }
}
