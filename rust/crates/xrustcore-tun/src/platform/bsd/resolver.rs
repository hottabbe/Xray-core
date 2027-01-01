use std::{io, net::IpAddr};

use super::Host;
use crate::platform::CommandRunner;

/// FreeBSD resolvconf owns the backup. Darwin has no equivalent per-link
/// rollback, so snapshot the manual settings of enabled services in memory.
pub(crate) enum Resolver {
    FreeBsd { added: bool },
    Darwin { backups: Vec<(String, Vec<String>)> },
}

impl Resolver {
    pub(in crate::platform) fn new(host: Host) -> Self {
        match host {
            Host::FreeBsd => Self::FreeBsd { added: false },
            Host::Darwin => Self::Darwin {
                backups: Vec::new(),
            },
        }
    }

    pub(crate) fn apply(
        &mut self,
        runner: &dyn CommandRunner,
        interface: &str,
        address: &str,
    ) -> io::Result<()> {
        match self {
            Self::FreeBsd { added } => {
                runner
                    .output(
                        "resolvconf",
                        &["-a", interface, "-x"],
                        &format!("nameserver {address}\n"),
                    )
                    .map_err(|e| io::Error::other(format!("resolvconf -a failed: {e}")))?;
                *added = true;
                if !resolvconf_applied(runner, address)? {
                    return Err(io::Error::other(format!(
                        "resolvconf did not apply {address} to any resolver"
                    )));
                }
            }
            Self::Darwin { backups } => {
                // Include fallback services so a change of physical default
                // does not immediately restore the DHCP nameservers.
                let services = networksetup(runner, &["-listallnetworkservices"])?;
                for name in services
                    .lines()
                    .skip(1)
                    .map(str::trim)
                    .filter(|n| !n.is_empty() && !n.starts_with('*'))
                {
                    let reply = networksetup(runner, &["-getdnsservers", name])?;
                    let previous = if reply.starts_with("There aren't any DNS Servers set on ") {
                        vec!["Empty".to_owned()]
                    } else {
                        let servers: Vec<_> = reply.split_whitespace().map(str::to_owned).collect();
                        if servers.is_empty()
                            || servers.iter().any(|ip| {
                                ip.split('%')
                                    .next()
                                    .unwrap_or_default()
                                    .parse::<IpAddr>()
                                    .is_err()
                            })
                        {
                            return Err(io::Error::other(format!(
                                "cannot back up DNS servers for {name}"
                            )));
                        }
                        servers
                    };
                    backups.push((name.to_owned(), previous));
                    networksetup(runner, &["-setdnsservers", name, address])?;
                }
                if backups.is_empty() {
                    return Err(io::Error::other("no enabled network services"));
                }
                // Check the effective default resolver, not supplemental
                // domain-specific or multicast resolvers.
                let state = runner.output("scutil", &["--dns"], "")?;
                let mut servers = state
                    .split("resolver #")
                    .nth(1)
                    .unwrap_or_default()
                    .lines()
                    .map(str::trim)
                    .filter(|line| line.starts_with("nameserver["))
                    .filter_map(|line| line.split_once(':').map(|(_, ip)| ip.trim()));
                if servers.next() != Some(address) || servers.any(|ip| ip != address) {
                    return Err(io::Error::other(format!(
                        "scutil did not confirm default DNS {address}"
                    )));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn restore(
        &mut self,
        runner: &dyn CommandRunner,
        interface: &str,
    ) -> io::Result<()> {
        match self {
            Self::FreeBsd { added } if *added => {
                runner.run("resolvconf", &["-d", interface]).map_err(|e| {
                    io::Error::other(format!("resolvconf -d {interface} failed: {e}"))
                })?;
                *added = false;
            }
            Self::Darwin { backups } => {
                let mut errors = Vec::new();
                backups.reverse();
                backups.retain(|(name, servers)| {
                    let mut args = vec!["-setdnsservers", name.as_str()];
                    args.extend(servers.iter().map(String::as_str));
                    if let Err(error) = networksetup(runner, &args) {
                        errors.push(format!("{name}: {error}"));
                        return true;
                    }
                    false
                });
                backups.reverse();
                if !errors.is_empty() {
                    return Err(io::Error::other(errors.join("; ")));
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn networksetup(runner: &dyn CommandRunner, args: &[&str]) -> io::Result<String> {
    let result = runner.output("networksetup", args, "")?;
    if result.contains("** Error:") {
        return Err(io::Error::other(result));
    }
    Ok(result)
}

fn resolvconf_applied(runner: &dyn CommandRunner, address: &str) -> io::Result<bool> {
    let config = runner.read_file("/etc/resolv.conf")?;
    let mut found = false;
    let mut exclusive = true;
    for line in config.lines() {
        let mut fields = line.split_whitespace();
        if let (Some("nameserver"), Some(ip), None) = (fields.next(), fields.next(), fields.next())
        {
            if ip == address {
                found = true;
            } else if !ip.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) {
                exclusive = false;
            }
        }
    }
    if found && exclusive {
        return Ok(true);
    }
    // local-unbound disables the libc subscriber. Inspect its generated
    // forwarding file without executing any shell from resolvconf.conf.
    let settings = match runner.read_file("/etc/resolvconf.conf") {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        other => other?,
    };
    let path = settings
        .lines()
        .find_map(|line| line.trim().strip_prefix("unbound_conf="))
        .unwrap_or_default()
        .trim_matches(['"', '\'']);
    if path.is_empty() {
        return Ok(false);
    }
    Ok(runner
        .read_file(path)?
        .lines()
        .any(|line| line.split_whitespace().eq(["forward-addr:", address])))
}
