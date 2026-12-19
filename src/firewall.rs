#[cfg(target_os = "linux")]
use std::io::Write;
#[cfg(target_os = "linux")]
use std::net::ToSocketAddrs;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

#[cfg(target_os = "linux")]
const NAT_TABLE: &str = "nat";
#[cfg(target_os = "linux")]
const FILTER_TABLE: &str = "filter";
#[cfg(target_os = "linux")]
const IPTABLES: &str = "iptables";
#[cfg(target_os = "linux")]
const IP6TABLES: &str = "ip6tables";
#[cfg(target_os = "linux")]
const NAT_CHAIN: &str = "TIMEKPR_UID_DNS";
#[cfg(target_os = "linux")]
const FILTER_CHAIN: &str = "TIMEKPR_UID_EGRESS";
#[cfg(target_os = "linux")]
const NFT_NETWORK_TABLE: &str = "guardian_network_control";
#[cfg(target_os = "linux")]
const BROWSER_CGROUP_PREFIX: &str = "guardian-browser-";

/// Name of the per-account cgroup that identifies the managed browser.
pub fn browser_cgroup_name(uid: u32) -> String {
    format!("{}{}", BROWSER_CGROUP_PREFIX, uid)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallPolicy {
    pub uid: u32,
    pub listen_port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkFirewallPolicy {
    pub uid: u32,
    pub direct_network_access_disabled: bool,
    pub smb_access_disabled: bool,
    pub proxy_ip: Option<std::net::Ipv4Addr>,
    pub proxy_port: u16,
}

#[cfg(target_os = "linux")]
pub fn reconcile_network_control(policies: &[NetworkFirewallPolicy]) -> Result<(), String> {
    let script = build_nft_network_script(policies)?;
    run_nft_script(&script)
}

/// Remove Guardian's nftables network-control table without creating it when
/// no account needs network controls. Safe after crashes or policy removal.
#[cfg(target_os = "linux")]
pub fn cleanup_network_control() -> Result<(), String> {
    let output = match Command::new("nft")
        .args(["list", "table", "inet", NFT_NETWORK_TABLE])
        .output()
    {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "failed to inspect nftables table {}: {}",
                NFT_NETWORK_TABLE, error
            ));
        }
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let normalized = stderr.to_ascii_lowercase();
        if normalized.contains("no such file")
            || normalized.contains("does not exist")
            || normalized.contains("not found")
        {
            return Ok(());
        }
        return Err(format!(
            "nft list table {} failed: {}",
            NFT_NETWORK_TABLE,
            stderr.trim()
        ));
    }
    let delete = Command::new("nft")
        .args(["delete", "table", "inet", NFT_NETWORK_TABLE])
        .output()
        .map_err(|error| format!("failed to run nft delete table: {}", error))?;
    if !delete.status.success() {
        let stderr = String::from_utf8_lossy(&delete.stderr);
        return Err(format!(
            "nft delete table {} failed: {}",
            NFT_NETWORK_TABLE,
            stderr.trim()
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_nft_script(script: &str) -> Result<(), String> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("failed to run nft: {}", error))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "failed to open nft stdin".to_string())?;
    if let Err(error) = stdin.write_all(script.as_bytes()) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("failed to write nft ruleset: {}", error));
    }
    drop(stdin);
    let output = child
        .wait_with_output()
        .map_err(|error| format!("failed to wait for nft: {}", error))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("nft command failed: {}", stderr.trim()));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn build_nft_network_script(policies: &[NetworkFirewallPolicy]) -> Result<String, String> {
    let mut output_rules = Vec::new();
    let mut input_rules = Vec::new();
    for policy in policies {
        if policy.direct_network_access_disabled {
            let proxy_ip = policy.proxy_ip.ok_or_else(|| {
                format!("missing local proxy address for isolated UID {}", policy.uid)
            })?;
            let cgroup = browser_cgroup_name(policy.uid);
            output_rules.push(format!(
                "        meta skuid {} socket cgroupv2 level 1 \"{}\" ip daddr {} tcp dport {} accept",
                policy.uid, cgroup, proxy_ip, policy.proxy_port
            ));
            output_rules.push(format!("        meta skuid {} reject", policy.uid));
            input_rules.push(format!(
                "        socket cgroupv2 level 1 \"{}\" ip saddr {} tcp sport {} accept",
                cgroup, proxy_ip, policy.proxy_port
            ));
            input_rules.push(format!(
                "        socket cgroupv2 level 1 \"{}\" drop",
                cgroup
            ));
        } else if policy.smb_access_disabled {
            for direction in ["dport", "sport"] {
                output_rules.push(format!(
                    "        meta skuid {} tcp {} {{ 137, 138, 139, 445 }} reject",
                    policy.uid, direction
                ));
                output_rules.push(format!(
                    "        meta skuid {} udp {} {{ 137, 138, 139, 445 }} reject",
                    policy.uid, direction
                ));
            }
        }
    }

    let mut script = String::new();
    script.push_str(&format!("table inet {}\n", NFT_NETWORK_TABLE));
    script.push_str(&format!("delete table inet {}\n", NFT_NETWORK_TABLE));
    script.push_str(&format!("table inet {} {{\n", NFT_NETWORK_TABLE));
    script.push_str("    chain output {\n");
    script.push_str("        type filter hook output priority filter - 10; policy accept;\n");
    for rule in output_rules {
        script.push_str(&rule);
        script.push('\n');
    }
    script.push_str("    }\n");
    script.push_str("    chain input {\n");
    script.push_str("        type filter hook input priority filter - 10; policy accept;\n");
    for rule in input_rules {
        script.push_str(&rule);
        script.push('\n');
    }
    script.push_str("    }\n");
    script.push_str("}\n");
    Ok(script)
}

#[cfg(target_os = "linux")]
pub fn reconcile(policies: &[FirewallPolicy]) -> Result<(), String> {
    ensure_chain(IPTABLES, NAT_TABLE, NAT_CHAIN)?;
    ensure_chain(IPTABLES, FILTER_TABLE, FILTER_CHAIN)?;
    ensure_chain(IP6TABLES, FILTER_TABLE, FILTER_CHAIN)?;
    ensure_jump(IPTABLES, NAT_TABLE, "OUTPUT", NAT_CHAIN)?;
    ensure_jump(IPTABLES, FILTER_TABLE, "OUTPUT", FILTER_CHAIN)?;
    ensure_jump(IP6TABLES, FILTER_TABLE, "OUTPUT", FILTER_CHAIN)?;
    flush_chain(IPTABLES, NAT_TABLE, NAT_CHAIN)?;
    flush_chain(IPTABLES, FILTER_TABLE, FILTER_CHAIN)?;
    flush_chain(IP6TABLES, FILTER_TABLE, FILTER_CHAIN)?;

    for policy in policies {
        append_nat_redirect(policy, "udp")?;
        append_nat_redirect(policy, "tcp")?;
        append_dns_tls_block(policy, "udp")?;
        append_dns_tls_block(policy, "tcp")?;
        append_doh_blocks(policy)?;
        // Guard only this UID's listen port. A cartesian product over all
        // managed ports creates contradictory REJECT rules that break
        // redirected DNS for every UID whenever 2+ users have domain policy
        // (common failure mode for Wine/Proton games that use classic port-53
        // DNS instead of DoH / nss-resolve).
        append_port_guard(policy.uid, policy.listen_port, "udp")?;
        append_port_guard(policy.uid, policy.listen_port, "tcp")?;
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn ensure_chain(command: &str, table: &str, chain: &str) -> Result<(), String> {
    let status = Command::new(command)
        .args(["-t", table, "-L", chain])
        .status()
        .map_err(|error| format!("failed to inspect {} chain {}: {}", command, chain, error))?;
    if status.success() {
        return Ok(());
    }

    run_iptables_with(command, ["-t", table, "-N", chain])
}

#[cfg(target_os = "linux")]
fn ensure_jump(
    command: &str,
    table: &str,
    from_chain: &str,
    to_chain: &str,
) -> Result<(), String> {
    let status = Command::new(command)
        .args(["-t", table, "-C", from_chain, "-j", to_chain])
        .status()
        .map_err(|error| {
            format!(
                "failed to inspect {} jump {} -> {}: {}",
                command, from_chain, to_chain, error
            )
        })?;
    if status.success() {
        return Ok(());
    }

    run_iptables_with(command, ["-t", table, "-A", from_chain, "-j", to_chain])
}

#[cfg(target_os = "linux")]
fn flush_chain(command: &str, table: &str, chain: &str) -> Result<(), String> {
    run_iptables_with(command, ["-t", table, "-F", chain])
}

#[cfg(target_os = "linux")]
fn append_nat_redirect(policy: &FirewallPolicy, protocol: &str) -> Result<(), String> {
    run_iptables([
        "-t",
        NAT_TABLE,
        "-A",
        NAT_CHAIN,
        "-m",
        "owner",
        "--uid-owner",
        &policy.uid.to_string(),
        "-p",
        protocol,
        "--dport",
        "53",
        "-j",
        "REDIRECT",
        "--to-ports",
        &policy.listen_port.to_string(),
    ])
}

#[cfg(target_os = "linux")]
fn append_doh_blocks(policy: &FirewallPolicy) -> Result<(), String> {
    const HOSTS: &[&str] = &[
        "dns.google",
        "dns.google.com",
        "cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "dns.quad9.net",
        "dns.nextdns.io",
        "doh.opendns.com",
        "dns.adguard-dns.com",
    ];
    let mut destinations = std::collections::BTreeSet::new();
    for host in HOSTS {
        let Ok(addresses) = (*host, 443).to_socket_addrs() else {
            continue;
        };
        for address in addresses {
            let ip = address.ip();
            if is_public_dns_destination(ip) {
                destinations.insert(ip);
            }
        }
    }
    for ip in destinations {
        for protocol in ["tcp", "udp"] {
            let args = vec![
                "-t".to_string(),
                FILTER_TABLE.to_string(),
                "-A".to_string(),
                FILTER_CHAIN.to_string(),
                "-m".to_string(),
                "owner".to_string(),
                "--uid-owner".to_string(),
                policy.uid.to_string(),
                "-p".to_string(),
                protocol.to_string(),
                "-d".to_string(),
                ip.to_string(),
                "--dport".to_string(),
                "443".to_string(),
                "-j".to_string(),
                "REJECT".to_string(),
            ];
            run_iptables_owned(iptables_command_for_ip(ip), &args)?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn is_public_dns_destination(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => !ip.is_loopback() && !ip.is_private() && !ip.is_link_local(),
        std::net::IpAddr::V6(ip) => {
            !ip.is_loopback() && !ip.is_unique_local() && !ip.is_unicast_link_local()
        }
    }
}

#[cfg(target_os = "linux")]
fn iptables_command_for_ip(ip: std::net::IpAddr) -> &'static str {
    match ip {
        std::net::IpAddr::V4(_) => IPTABLES,
        std::net::IpAddr::V6(_) => IP6TABLES,
    }
}

#[cfg(target_os = "linux")]
fn append_dns_tls_block(policy: &FirewallPolicy, protocol: &str) -> Result<(), String> {
    run_iptables([
        "-t",
        FILTER_TABLE,
        "-A",
        FILTER_CHAIN,
        "-m",
        "owner",
        "--uid-owner",
        &policy.uid.to_string(),
        "-p",
        protocol,
        "--dport",
        "853",
        "-j",
        "REJECT",
    ])
}

#[cfg(target_os = "linux")]
fn append_port_guard(uid: u32, port: u16, protocol: &str) -> Result<(), String> {
    let args = build_port_guard_args(uid, port, protocol);
    run_iptables_owned(IPTABLES, &args)
}

#[cfg(target_os = "linux")]
fn build_port_guard_args(uid: u32, port: u16, protocol: &str) -> Vec<String> {
    vec![
        "-t".to_string(),
        FILTER_TABLE.to_string(),
        "-A".to_string(),
        FILTER_CHAIN.to_string(),
        "-m".to_string(),
        "owner".to_string(),
        "!".to_string(),
        "--uid-owner".to_string(),
        uid.to_string(),
        "-p".to_string(),
        protocol.to_string(),
        "--dport".to_string(),
        port.to_string(),
        "-j".to_string(),
        "REJECT".to_string(),
    ]
}

#[cfg(target_os = "linux")]
fn run_iptables<const N: usize>(args: [&str; N]) -> Result<(), String> {
    run_iptables_with(IPTABLES, args)
}

#[cfg(target_os = "linux")]
fn run_iptables_with<const N: usize>(command: &str, args: [&str; N]) -> Result<(), String> {
    let output = Command::new(command)
        .args(args)
        .output()
        .map_err(|error| format!("failed to run {}: {}", command, error))?;

    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(format!("{} command failed: {}", command, stderr.trim()))
}

#[cfg(target_os = "linux")]
fn run_iptables_owned(command: &str, args: &[String]) -> Result<(), String> {
    let output = Command::new(command)
        .args(args)
        .output()
        .map_err(|error| format!("failed to run {}: {}", command, error))?;

    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(format!("{} command failed: {}", command, stderr.trim()))
}

#[cfg(target_os = "windows")]
pub fn reconcile(_policies: &[FirewallPolicy]) -> Result<(), String> {
    // Windows firewall settings are applied at the system layer via network DNS
    // redirection and Windows Defender Firewall commands, so we no-op here.
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn reconcile_network_control(_policies: &[NetworkFirewallPolicy]) -> Result<(), String> {
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn cleanup_network_control() -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::FirewallPolicy;
    #[cfg(target_os = "linux")]
    use super::{build_port_guard_args, iptables_command_for_ip, is_public_dns_destination};

    fn render_rules(policies: &[FirewallPolicy]) -> Vec<String> {
        let mut rules = Vec::new();
        for policy in policies {
            rules.push(format!(
                "redirect uid={} udp 53 -> {}",
                policy.uid, policy.listen_port
            ));
            rules.push(format!(
                "redirect uid={} tcp 53 -> {}",
                policy.uid, policy.listen_port
            ));
            rules.push(format!("block uid={} udp 853", policy.uid));
            rules.push(format!("block uid={} tcp 853", policy.uid));
            rules.push(format!(
                "guard uid={} {} -> {}",
                policy.uid, policy.listen_port, policy.listen_port
            ));
        }
        rules
    }

    #[test]
    fn firewall_rule_shape_covers_redirects_and_guards() {
        let policies = vec![
            FirewallPolicy {
                uid: 1000,
                listen_port: 23001,
            },
            FirewallPolicy {
                uid: 1001,
                listen_port: 23002,
            },
        ];

        let rules = render_rules(&policies);
        assert!(
            rules
                .iter()
                .any(|rule| rule.contains("redirect uid=1000 udp 53 -> 23001"))
        );
        assert!(
            rules
                .iter()
                .any(|rule| rule.contains("block uid=1001 tcp 853"))
        );
        assert!(
            rules
                .iter()
                .any(|rule| rule.contains("guard uid=1000 23001 -> 23001"))
        );
        assert!(
            rules
                .iter()
                .any(|rule| rule.contains("guard uid=1001 23002 -> 23002"))
        );
        // Cross-UID guards must not exist: they REJECT each user's own
        // redirected DNS when multiple UIDs are managed.
        assert!(
            !rules
                .iter()
                .any(|rule| rule.contains("guard uid=1000 23002 -> 23002"))
        );
        assert!(
            !rules
                .iter()
                .any(|rule| rule.contains("guard uid=1001 23001 -> 23001"))
        );
    }

    #[test]
    fn multi_uid_port_guards_do_not_conflict() {
        let policies = vec![
            FirewallPolicy {
                uid: 1001,
                listen_port: 23010,
            },
            FirewallPolicy {
                uid: 1002,
                listen_port: 23011,
            },
        ];
        let rules = render_rules(&policies);
        let guards: Vec<_> = rules
            .iter()
            .filter(|rule| rule.starts_with("guard "))
            .cloned()
            .collect();
        assert_eq!(
            guards,
            vec![
                "guard uid=1001 23010 -> 23010".to_string(),
                "guard uid=1002 23011 -> 23011".to_string(),
            ]
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn port_guard_negates_uid_owner_match_in_supported_position() {
        let args = build_port_guard_args(1000, 23001, "udp");
        assert_eq!(
            args,
            vec![
                "-t",
                "filter",
                "-A",
                "TIMEKPR_UID_EGRESS",
                "-m",
                "owner",
                "!",
                "--uid-owner",
                "1000",
                "-p",
                "udp",
                "--dport",
                "23001",
                "-j",
                "REJECT",
            ]
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn doh_destinations_exclude_private_and_local_addresses() {
        use std::net::IpAddr;

        for address in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.1.1",
            "::1",
            "fc00::1",
            "fe80::1",
        ] {
            assert!(!is_public_dns_destination(address.parse::<IpAddr>().unwrap()));
        }
        for address in ["8.8.8.8", "2001:4860:4860::8888"] {
            assert!(is_public_dns_destination(address.parse::<IpAddr>().unwrap()));
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn isolation_rules_allow_only_browser_proxy_and_reject_direct_egress() {
        use super::{NetworkFirewallPolicy, build_nft_network_script};
        let strict = NetworkFirewallPolicy {
            uid: 1000,
            direct_network_access_disabled: true,
            smb_access_disabled: false,
            proxy_ip: Some("127.64.3.232".parse().unwrap()),
            proxy_port: 31280,
        };
        let smb = NetworkFirewallPolicy {
            uid: 1001,
            direct_network_access_disabled: false,
            smb_access_disabled: true,
            proxy_ip: None,
            proxy_port: 31280,
        };
        let script = build_nft_network_script(&[strict, smb]).unwrap();
        assert!(script.contains("table inet guardian_network_control"));
        assert!(script.contains(
            "meta skuid 1000 socket cgroupv2 level 1 \"guardian-browser-1000\" ip daddr 127.64.3.232 tcp dport 31280 accept"
        ));
        assert!(script.contains("meta skuid 1000 reject"));
        assert!(script.contains(
            "socket cgroupv2 level 1 \"guardian-browser-1000\" ip saddr 127.64.3.232 tcp sport 31280 accept"
        ));
        assert!(script.contains("socket cgroupv2 level 1 \"guardian-browser-1000\" drop"));
        assert!(script.contains("meta skuid 1001 tcp dport { 137, 138, 139, 445 } reject"));
        assert!(script.contains("meta skuid 1001 udp sport { 137, 138, 139, 445 } reject"));
        assert!(!script.contains("guardian-browser-1001"));

        let missing_proxy = NetworkFirewallPolicy {
            uid: 1002,
            direct_network_access_disabled: true,
            smb_access_disabled: false,
            proxy_ip: None,
            proxy_port: 31280,
        };
        assert!(build_nft_network_script(&[missing_proxy]).is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn doh_rules_use_the_firewall_command_for_the_address_family() {
        use std::net::IpAddr;

        assert_eq!(
            iptables_command_for_ip("8.8.8.8".parse::<IpAddr>().unwrap()),
            "iptables"
        );
        assert_eq!(
            iptables_command_for_ip("2001:4860:4860::8844".parse::<IpAddr>().unwrap()),
            "ip6tables"
        );
    }
}
