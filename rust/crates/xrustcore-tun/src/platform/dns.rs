//! System DNS takeover (Go `tun_linux.go`, `tun_freebsd.go`,
//! `ConfigureSystemDNS`, `tun_system_dns.go` routing preflight helpers).
//!
//! Linux uses systemd-resolved per-link settings; the backup/restore
//! mechanism is `resolvectl revert <iface>`, exactly like Go. No file such as
//! `/etc/resolv.conf` is modified directly, and every command goes through the
//! injectable [`CommandRunner`] so tests never touch the host resolver.

use std::{
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    process::{Command, Stdio},
    sync::Arc,
};

use crate::IpPrefix;

/// Executes an external command. Tests inject a
/// recorder double.
pub trait CommandRunner: Send + Sync {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<()>;

    fn output(&self, _program: &str, _args: &[&str], _stdin: &str) -> io::Result<String> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn read_file(&self, _path: &str) -> io::Result<String> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Production runner using `std::process::Command`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemCommandRunner;

impl CommandRunner for SystemCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<()> {
        self.output(program, args, "").map(drop)
    }

    fn read_file(&self, path: &str) -> io::Result<String> {
        std::fs::read_to_string(path)
    }

    fn output(&self, program: &str, args: &[&str], stdin: &str) -> io::Result<String> {
        let mut command = Command::new(program);
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        command
            .env("PATH", "/sbin:/usr/sbin:/bin:/usr/bin")
            .env("LC_ALL", "C");
        command.args(args);
        let output = if stdin.is_empty() {
            command.output()?
        } else {
            let mut child = command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            let written = child
                .stdin
                .take()
                .expect("piped stdin")
                .write_all(stdin.as_bytes());
            let output = child.wait_with_output()?;
            if output.status.success() {
                written?;
            }
            output
        };
        if output.status.success() {
            return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
        }
        let mut detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if detail.is_empty() {
            detail = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        }
        let message = if detail.is_empty() {
            format!("{program} exited with {}", output.status)
        } else {
            format!("{program} exited with {}: {detail}", output.status)
        };
        Err(io::Error::other(message))
    }
}

/// Derives the interface source address and the gateway-side DNS address from
/// configured `gateway` prefixes: the first IPv4 gateway, or without one the
/// first IPv6 gateway, and the next address (as in Go `systemDNSAddrs`).
pub fn system_dns_addrs(gateway: &[IpPrefix]) -> Option<(IpAddr, IpAddr)> {
    let mut first_v6 = None;
    for prefix in gateway {
        let address = prefix.address();
        if let IpAddr::V4(ip) = address {
            let next = u32::from(ip).checked_add(1)?;
            return Some((address, IpAddr::V4(Ipv4Addr::from(next))));
        }
        if first_v6.is_none() {
            first_v6 = Some(address);
        }
    }
    let address = first_v6?;
    if let IpAddr::V6(ip) = address {
        let next = u128::from(ip).checked_add(1)?;
        return Some((address, IpAddr::V6(Ipv6Addr::from(next))));
    }
    None
}

/// Builds `resolvectl <action> <iface> [extra...]` arguments, as in Go
/// `buildResolvectlArgs`.
pub fn resolvectl_args(action: &str, interface: &str, extra: &[&str]) -> Vec<String> {
    let mut args = Vec::with_capacity(2 + extra.len());
    args.push(action.to_owned());
    args.push(interface.to_owned());
    args.extend(extra.iter().map(|value| (*value).to_owned()));
    args
}

/// Resolver state with Go's dirty/rollback tracking.
pub struct SystemDns {
    interface: String,
    runner: Arc<dyn CommandRunner>,
    set: bool,
    dirty: bool,
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        all(test, target_os = "linux")
    ))]
    bsd: Option<super::bsd::Resolver>,
}

impl std::fmt::Debug for SystemDns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemDns")
            .field("interface", &self.interface)
            .field("set", &self.set)
            .field("dirty", &self.dirty)
            .finish_non_exhaustive()
    }
}

impl SystemDns {
    pub fn new(interface: impl Into<String>, runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            interface: interface.into(),
            runner,
            set: false,
            dirty: false,
            #[cfg(any(
                target_os = "macos",
                target_os = "freebsd",
                all(test, target_os = "linux")
            ))]
            bsd: None,
        }
    }

    /// Selects the native resolver, retaining `new` for explicit resolvectl users.
    pub fn native(interface: impl Into<String>, runner: Arc<dyn CommandRunner>) -> Self {
        let dns = Self::new(interface, runner);
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        let dns = dns.with_bsd(super::bsd::HOST);
        dns
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        all(test, target_os = "linux")
    ))]
    pub(super) fn with_bsd(mut self, host: super::bsd::Host) -> Self {
        self.bsd = Some(super::bsd::Resolver::new(host));
        self
    }

    /// Convenience constructor for the production `resolvectl` runner.
    pub fn resolvectl(interface: impl Into<String>) -> Self {
        Self::new(interface, Arc::new(SystemCommandRunner))
    }

    pub fn is_set(&self) -> bool {
        self.set
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    fn run_resolvectl(&self, action: &str, extra: &[&str]) -> io::Result<()> {
        let args = resolvectl_args(action, &self.interface, extra);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.runner
            .run("resolvectl", &refs)
            .map_err(|error| io::Error::other(format!("resolvectl {action} failed: {error}")))
    }

    /// Retries a previously failed revert before applying anything new.
    pub fn ensure_clean(&mut self) -> io::Result<()> {
        if !self.dirty {
            return Ok(());
        }
        if let Err(error) = self.revert_only() {
            return Err(io::Error::other(format!(
                "previous system DNS revert still failing: {error}"
            )));
        }
        Ok(())
    }

    fn restore(&mut self) -> io::Result<()> {
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            all(test, target_os = "linux")
        ))]
        if let Some(bsd) = &mut self.bsd {
            return bsd.restore(self.runner.as_ref(), &self.interface);
        }
        self.run_resolvectl("revert", &[])
    }

    fn revert_only(&mut self) -> io::Result<()> {
        let result = self.restore();
        self.dirty = result.is_err();
        if result.is_ok() {
            self.set = false;
        }
        result
    }

    fn rollback(&mut self, cause: io::Error) -> io::Error {
        if let Err(error) = self.restore() {
            self.dirty = true;
            return io::Error::other(format!(
                "revert failed, per-link DNS settings may remain: {cause}; {error}"
            ));
        }
        cause
    }

    /// Applies the resolver configuration with rollback on partial failure.
    /// Idempotent once applied.
    pub fn apply(&mut self, address: IpAddr) -> io::Result<()> {
        if self.set {
            return Ok(());
        }
        if self.interface.is_empty() {
            return Err(io::Error::other("interface not available"));
        }
        self.ensure_clean()?;
        let address = address.to_string();
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            all(test, target_os = "linux")
        ))]
        if let Some(bsd) = &mut self.bsd {
            if let Err(cause) = bsd.apply(self.runner.as_ref(), &self.interface, &address) {
                return Err(self.rollback(cause));
            }
            self.set = true;
            return Ok(());
        }
        self.run_resolvectl("dns", &[address.as_str()])?;
        if let Err(cause) = self
            .run_resolvectl("domain", &["~."])
            .and_then(|()| self.run_resolvectl("default-route", &["true"]))
        {
            return Err(self.rollback(cause));
        }
        self.set = true;
        Ok(())
    }

    /// Explicit revert; only meaningful when applied or dirty.
    pub fn unset(&mut self) -> io::Result<()> {
        if !self.set && !self.dirty {
            return Ok(());
        }
        if self.interface.is_empty() {
            // The link is gone and its per-link settings went with it.
            self.set = false;
            self.dirty = false;
            return Ok(());
        }
        self.revert_only()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    fn prefix(value: &str) -> IpPrefix {
        value.parse().unwrap()
    }

    struct MockRunner {
        calls: Mutex<Vec<Vec<String>>>,
        fail_action: Mutex<Option<String>>,
    }

    impl MockRunner {
        fn new(fail_action: Option<&str>) -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                fail_action: Mutex::new(fail_action.map(str::to_owned)),
            })
        }

        fn calls(&self) -> Vec<String> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .map(|call| call.join(" "))
                .collect()
        }

        fn clear(&self) {
            self.calls.lock().unwrap().clear();
        }
    }

    impl CommandRunner for MockRunner {
        fn run(&self, program: &str, args: &[&str]) -> io::Result<()> {
            let mut call = Vec::with_capacity(args.len() + 1);
            call.push(program.to_owned());
            call.extend(args.iter().map(|value| (*value).to_owned()));
            self.calls.lock().unwrap().push(call);
            let fail = self
                .fail_action
                .lock()
                .unwrap()
                .as_deref()
                .is_some_and(|action| args.first() == Some(&action));
            if fail {
                Err(io::Error::other("boom"))
            } else {
                Ok(())
            }
        }
    }

    type DnsAddressCase<'a> = (&'a [&'a str], Option<(&'a str, &'a str)>);

    #[test]
    fn derives_dns_addresses_like_go() {
        let cases: &[DnsAddressCase<'_>] = &[
            (
                &["192.168.100.1/30"],
                Some(("192.168.100.1", "192.168.100.2")),
            ),
            (&["10.0.0.1/16"], Some(("10.0.0.1", "10.0.0.2"))),
            (
                &["fc00::1/64", "172.18.0.1/30"],
                Some(("172.18.0.1", "172.18.0.2")),
            ),
            (&[], None),
            (&["fc00::1/64"], Some(("fc00::1", "fc00::2"))),
            (&["fc00::1/64", "fd00::1/64"], Some(("fc00::1", "fc00::2"))),
            (&["255.255.255.255/32"], None),
            (&["ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"], None),
        ];
        for (gateway, expected) in cases {
            let prefixes: Vec<IpPrefix> = gateway.iter().map(|value| prefix(value)).collect();
            let got = system_dns_addrs(&prefixes);
            match expected {
                None => assert_eq!(got, None, "{gateway:?}"),
                Some((source, dns)) => {
                    let (source, dns) = (source.parse().unwrap(), dns.parse().unwrap());
                    assert_eq!(got, Some((source, dns)), "{gateway:?}");
                }
            }
        }
    }

    #[test]
    fn builds_resolvectl_arguments_like_go() {
        assert_eq!(
            resolvectl_args("revert", "xray_tun", &[]),
            ["revert", "xray_tun"]
        );
        assert_eq!(
            resolvectl_args("dns", "xray_tun", &["192.168.100.2"]),
            ["dns", "xray_tun", "192.168.100.2"]
        );
        assert_eq!(
            resolvectl_args("dns", "xray_tun", &["192.168.100.2", "fc00::2"]),
            ["dns", "xray_tun", "192.168.100.2", "fc00::2"]
        );
        assert_eq!(
            resolvectl_args("domain", "xray_tun", &["~."]),
            ["domain", "xray_tun", "~."]
        );
        assert_eq!(
            resolvectl_args("default-route", "xray_tun", &["true"]),
            ["default-route", "xray_tun", "true"]
        );
    }

    #[test]
    fn applies_in_order_and_is_idempotent_then_reverts() {
        let runner = MockRunner::new(None);
        let mut dns = SystemDns::new("xray_tun", runner.clone());
        dns.apply("192.168.100.2".parse().unwrap()).unwrap();
        assert!(dns.is_set());
        assert!(!dns.is_dirty());
        assert_eq!(
            runner.calls(),
            [
                "resolvectl dns xray_tun 192.168.100.2",
                "resolvectl domain xray_tun ~.",
                "resolvectl default-route xray_tun true"
            ]
        );
        dns.apply("192.168.100.2".parse().unwrap()).unwrap();
        assert_eq!(runner.calls().len(), 3);

        runner.clear();
        dns.unset().unwrap();
        assert!(!dns.is_set());
        assert_eq!(runner.calls(), ["resolvectl revert xray_tun"]);
        dns.unset().unwrap();
        assert_eq!(runner.calls().len(), 1);
    }

    #[test]
    fn partial_failure_reverts_and_failed_revert_stays_dirty() {
        let runner = MockRunner::new(Some("domain"));
        let mut dns = SystemDns::new("xray_tun", runner.clone());
        let error = dns.apply("192.168.100.2".parse().unwrap()).unwrap_err();
        assert!(error.to_string().contains("resolvectl domain failed"));
        assert!(!dns.is_set());
        assert!(!dns.is_dirty());
        assert!(
            runner
                .calls()
                .iter()
                .any(|call| call == "resolvectl revert xray_tun")
        );

        struct FailDomainAndRevert(Arc<MockRunner>);
        impl CommandRunner for FailDomainAndRevert {
            fn run(&self, program: &str, args: &[&str]) -> io::Result<()> {
                if matches!(args.first(), Some(&"domain" | &"revert")) {
                    self.0.run(program, args)?;
                    return Err(io::Error::other("boom"));
                }
                self.0.run(program, args)
            }
        }
        let runner = MockRunner::new(None);
        let mut dns = SystemDns::new("xray_tun", Arc::new(FailDomainAndRevert(runner.clone())));
        let error = dns.apply("192.168.100.2".parse().unwrap()).unwrap_err();
        assert!(error.to_string().contains("revert failed"));
        assert!(dns.is_dirty());
        assert!(!dns.is_set());
        assert_eq!(
            runner.calls(),
            [
                "resolvectl dns xray_tun 192.168.100.2",
                "resolvectl domain xray_tun ~.",
                "resolvectl revert xray_tun"
            ]
        );
    }

    #[test]
    fn resolvectl_initial_failure_leaves_the_link_alone_and_final_failure_reverts() {
        let address = "fc00::2".parse().unwrap();
        let runner = MockRunner::new(Some("dns"));
        let mut dns = SystemDns::new("xray_tun", runner.clone());
        assert_eq!(
            dns.apply(address).unwrap_err().to_string(),
            "resolvectl dns failed: boom"
        );
        assert_eq!(runner.calls(), ["resolvectl dns xray_tun fc00::2"]);

        let runner = MockRunner::new(Some("default-route"));
        let mut dns = SystemDns::new("xray_tun", runner.clone());
        assert_eq!(
            dns.apply(address).unwrap_err().to_string(),
            "resolvectl default-route failed: boom"
        );
        assert!(!dns.is_set() && !dns.is_dirty());
        assert_eq!(
            runner.calls(),
            [
                "resolvectl dns xray_tun fc00::2",
                "resolvectl domain xray_tun ~.",
                "resolvectl default-route xray_tun true",
                "resolvectl revert xray_tun"
            ]
        );
    }

    #[test]
    fn dirty_resolver_is_retried_before_applying() {
        struct FailFirstDomainAndRevert {
            runner: Arc<MockRunner>,
            failed_domain: Mutex<bool>,
            failed_revert: Mutex<bool>,
        }
        impl CommandRunner for FailFirstDomainAndRevert {
            fn run(&self, program: &str, args: &[&str]) -> io::Result<()> {
                if args.first() == Some(&"domain") {
                    let mut failed = self.failed_domain.lock().unwrap();
                    if !*failed {
                        *failed = true;
                        self.runner.run(program, args)?;
                        return Err(io::Error::other("boom"));
                    }
                }
                if args.first() == Some(&"revert") {
                    let mut failed = self.failed_revert.lock().unwrap();
                    if !*failed {
                        *failed = true;
                        self.runner.run(program, args)?;
                        return Err(io::Error::other("revert boom"));
                    }
                }
                self.runner.run(program, args)
            }
        }
        let runner = MockRunner::new(None);
        let mut dns = SystemDns::new(
            "xray_tun",
            Arc::new(FailFirstDomainAndRevert {
                runner: runner.clone(),
                failed_domain: Mutex::new(false),
                failed_revert: Mutex::new(false),
            }),
        );
        assert!(dns.apply("192.168.100.2".parse().unwrap()).is_err());
        assert!(dns.is_dirty());
        runner.clear();
        dns.ensure_clean().unwrap();
        assert!(!dns.is_dirty());
        assert_eq!(runner.calls(), ["resolvectl revert xray_tun"]);
        runner.clear();
        dns.apply("192.168.100.2".parse().unwrap()).unwrap();
        assert!(dns.is_set());
        assert_eq!(
            runner.calls(),
            [
                "resolvectl dns xray_tun 192.168.100.2",
                "resolvectl domain xray_tun ~.",
                "resolvectl default-route xray_tun true"
            ]
        );
    }

    #[test]
    fn dropping_a_failed_unset_does_not_retry_silently() {
        let runner = MockRunner::new(Some("revert"));
        {
            let mut dns = SystemDns::new("xray_tun", runner.clone());
            dns.set = true;
            assert!(dns.unset().is_err());
            assert!(dns.is_dirty());
        }
        assert_eq!(runner.calls(), ["resolvectl revert xray_tun"]);
    }

    #[test]
    fn unset_keeps_dirty_when_revert_fails_and_missing_interface_clears_state() {
        let runner = MockRunner::new(Some("revert"));
        let mut dns = SystemDns::new("xray_tun", runner.clone());
        dns.set = true;
        assert!(dns.unset().is_err());
        assert!(dns.is_dirty());
        assert_eq!(runner.calls(), ["resolvectl revert xray_tun"]);

        let runner = MockRunner::new(None);
        let mut dns = SystemDns::new("", runner.clone());
        dns.set = true;
        dns.dirty = true;
        dns.unset().unwrap();
        assert!(!dns.is_set());
        assert!(!dns.is_dirty());
        assert!(runner.calls().is_empty());
        assert!(dns.apply("192.168.100.2".parse().unwrap()).is_err());
    }
}
