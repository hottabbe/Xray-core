//! Android-style connection-to-UID process lookup hook.
//!
//! On older Android releases the owning UID of a TCP/UDP connection can be
//! read from `/proc/net/{tcp,udp}{,6}`. On API 30+ (or when `/proc` lookup
//! fails) the embedder-provided [`ProcessFinder`] callback is used instead.

use std::{
    fmt::Write as _,
    fs::File,
    io::{BufRead, BufReader, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
    sync::{Arc, RwLock},
};

const PROC_NET_BASE: &str = "/proc/net";
const SDK_THRESHOLD_GET_CONNECTION_OWNER: i32 = 30;
const MAX_PROC_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PROC_LINE_BYTES: usize = 4096;

/// Process identity returned by [`find_process`].
///
/// Android UID lookups report the UID as `pid` and its decimal string as
/// `name`, with an empty executable path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessInfo {
    /// Process ID, or UID for Android socket-owner lookups.
    pub pid: i32,
    /// Process name, or decimal UID for Android socket-owner lookups.
    pub name: String,
    /// Absolute executable path when available.
    pub path: String,
}

/// Failure of a process lookup.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ProcessLookupError {
    /// No process finder is registered and an Android `/proc` lookup was not
    /// applicable or did not find the connection.
    #[error("android process lookup must be registered before use")]
    Unavailable,
    /// The connection was not found in the inspected `/proc/net` table.
    #[error("process not found")]
    NotFound,
    /// The network, address or port arguments are invalid.
    #[error("invalid process lookup input: {0}")]
    BadInput(String),
    /// Reading a `/proc/net` table failed.
    #[error("process lookup I/O error: {0}")]
    Io(String),
}

/// Synchronous embedder callback resolving the UID owning a connection.
///
/// Returns the UID, or `-1` when unknown.
pub trait ProcessFinder: Send + Sync {
    /// Looks up the UID for the connection identified by the network and
    /// source/destination endpoints. Returns `-1` when unknown.
    fn find_process(
        &self,
        network: &str,
        src_ip: &str,
        src_port: u16,
        dest_ip: &str,
        dest_port: u16,
    ) -> i64;
}

static PROCESS_FINDER: RwLock<(Option<Arc<dyn ProcessFinder>>, i32)> = RwLock::new((None, 0));

/// Installs or clears the process finder and the Android SDK version used to
/// decide whether `/proc/net` lookup is attempted.
pub fn set_process_finder(finder: Option<Arc<dyn ProcessFinder>>, sdk_version: i32) {
    *PROCESS_FINDER
        .write()
        .unwrap_or_else(|poison| poison.into_inner()) = (finder, sdk_version);
}

/// Resolves the process (or Android UID) owning a connection.
///
/// When the configured SDK version is in `1..30`, the Android `/proc/net`
/// resolver is attempted first. If it does not resolve the connection (or the
/// SDK version is outside that range), the installed [`ProcessFinder`] is
/// called. A finder result of `-1` is returned as-is without an error. When no
/// finder is installed and `/proc` did not answer, returns
/// [`ProcessLookupError::Unavailable`].
pub fn find_process(
    network: &str,
    src_ip: &str,
    src_port: u16,
    dest_ip: &str,
    dest_port: u16,
) -> Result<ProcessInfo, ProcessLookupError> {
    let (finder, sdk_version) = PROCESS_FINDER
        .read()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone();
    find_process_inner(
        Path::new(PROC_NET_BASE),
        finder.as_deref(),
        sdk_version,
        network,
        src_ip,
        src_port,
        dest_ip,
        dest_port,
    )
}

#[allow(clippy::too_many_arguments)]
fn find_process_inner(
    base: &Path,
    finder: Option<&dyn ProcessFinder>,
    sdk_version: i32,
    network: &str,
    src_ip: &str,
    src_port: u16,
    dest_ip: &str,
    dest_port: u16,
) -> Result<ProcessInfo, ProcessLookupError> {
    if finder.is_some() && (dest_ip.is_empty() || dest_port == 0) {
        return Err(ProcessLookupError::BadInput(format!(
            "process finder: no destination for {network} {src_ip}:{src_port}"
        )));
    }
    if (1..SDK_THRESHOLD_GET_CONNECTION_OWNER).contains(&sdk_version)
        && let Ok(uid) = resolve_uid_from_proc(base, network, src_ip, src_port, dest_ip, dest_port)
    {
        return Ok(uid_info(i64::from(uid)));
    }
    match finder {
        Some(finder) => Ok(uid_info(
            finder.find_process(network, src_ip, src_port, dest_ip, dest_port),
        )),
        None => Err(ProcessLookupError::Unavailable),
    }
}

fn uid_info(uid: i64) -> ProcessInfo {
    ProcessInfo {
        pid: uid as i32,
        name: uid.to_string(),
        path: String::new(),
    }
}

fn resolve_uid_from_proc(
    base: &Path,
    network: &str,
    src_ip: &str,
    src_port: u16,
    dest_ip: &str,
    dest_port: u16,
) -> Result<u32, ProcessLookupError> {
    let ip = src_ip
        .parse::<IpAddr>()
        .map_err(|_| ProcessLookupError::BadInput(format!("bad src IP {src_ip}")))?;
    match ip {
        IpAddr::V4(ip4) => match resolve4(base, network, ip4, src_port, dest_ip, dest_port) {
            Ok(uid) => Ok(uid),
            Err(_) => resolve6(
                base,
                network,
                ip4.to_ipv6_mapped(),
                src_port,
                dest_ip,
                dest_port,
            ),
        },
        IpAddr::V6(ip6) => {
            if let Some(ip4) = ip6.to_ipv4_mapped() {
                match resolve4(base, network, ip4, src_port, dest_ip, dest_port) {
                    Ok(uid) => Ok(uid),
                    Err(_) => resolve6(base, network, ip6, src_port, dest_ip, dest_port),
                }
            } else {
                resolve6(base, network, ip6, src_port, dest_ip, dest_port)
            }
        }
    }
}

fn proc_file_path(
    base: &Path,
    network: &str,
    v6: bool,
) -> Result<std::path::PathBuf, ProcessLookupError> {
    let name = match (network, v6) {
        ("tcp", false) => "tcp",
        ("tcp", true) => "tcp6",
        ("udp", false) => "udp",
        ("udp", true) => "udp6",
        _ => {
            return Err(ProcessLookupError::BadInput(format!(
                "unsupported network {network}"
            )));
        }
    };
    Ok(base.join(name))
}

fn resolve4(
    base: &Path,
    network: &str,
    ip4: Ipv4Addr,
    src_port: u16,
    dest_ip: &str,
    dest_port: u16,
) -> Result<u32, ProcessLookupError> {
    let path = proc_file_path(base, network, false)?;
    let target = format_hex_addr4(ip4, src_port);
    let dest = format_dest_hex(dest_ip, dest_port, false);
    find_uid_in_proc_file(&path, &target, &dest)
}

fn resolve6(
    base: &Path,
    network: &str,
    ip6: Ipv6Addr,
    src_port: u16,
    dest_ip: &str,
    dest_port: u16,
) -> Result<u32, ProcessLookupError> {
    let path = proc_file_path(base, network, true)?;
    let target = format_hex_addr6(ip6, src_port);
    let dest = format_dest_hex(dest_ip, dest_port, true);
    find_uid_in_proc_file(&path, &target, &dest)
}

/// Formats a destination filter, or an empty string when destination matching
/// should be skipped (missing/invalid destination IP or zero port).
fn format_dest_hex(dest_ip: &str, dest_port: u16, v6: bool) -> String {
    if dest_ip.is_empty() || dest_port == 0 {
        return String::new();
    }
    let Ok(ip) = dest_ip.parse::<IpAddr>() else {
        return String::new();
    };
    if v6 {
        let ip6 = match ip {
            IpAddr::V6(ip6) => ip6,
            IpAddr::V4(ip4) => ip4.to_ipv6_mapped(),
        };
        format_hex_addr6(ip6, dest_port)
    } else {
        match ip {
            IpAddr::V4(ip4) => format_hex_addr4(ip4, dest_port),
            IpAddr::V6(ip6) => ip6
                .to_ipv4_mapped()
                .map_or_else(String::new, |ip4| format_hex_addr4(ip4, dest_port)),
        }
    }
}

/// `/proc/net/*` stores IPv4 in reverse byte order per 32-bit word.
fn format_hex_addr4(ip4: Ipv4Addr, port: u16) -> String {
    let [a, b, c, d] = ip4.octets();
    format!("{d:02X}{c:02X}{b:02X}{a:02X}:{port:04X}")
}

/// `/proc/net/*6` stores IPv6 as four little-endian 32-bit words.
fn format_hex_addr6(ip6: Ipv6Addr, port: u16) -> String {
    let octets = ip6.octets();
    let mut out = String::with_capacity(37);
    for word in 0..4 {
        let offset = word * 4;
        let _ = write!(
            out,
            "{:02X}{:02X}{:02X}{:02X}",
            octets[offset + 3],
            octets[offset + 2],
            octets[offset + 1],
            octets[offset],
        );
    }
    let _ = write!(out, ":{port:04X}");
    out
}

fn all_zeros(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte == b'0')
}

fn find_uid_in_proc_file(
    path: &Path,
    target_hex: &str,
    dest_hex: &str,
) -> Result<u32, ProcessLookupError> {
    let file = File::open(path).map_err(|error| ProcessLookupError::Io(error.to_string()))?;
    let mut reader = BufReader::new(file.take(MAX_PROC_FILE_BYTES));
    let mut line = Vec::new();
    let mut first = true;
    loop {
        line.clear();
        let read = reader
            .read_until(b'\n', &mut line)
            .map_err(|error| ProcessLookupError::Io(error.to_string()))?;
        if read == 0 {
            break;
        }
        if first {
            first = false;
            continue;
        }
        if line.len() > MAX_PROC_LINE_BYTES {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&line) else {
            continue;
        };
        let mut fields = text.split_ascii_whitespace();
        let Some(_sl) = fields.next() else {
            continue;
        };
        let Some(local) = fields.next() else {
            continue;
        };
        let Some(remote) = fields.next() else {
            continue;
        };
        let Some(_st) = fields.next() else {
            continue;
        };
        let Some(_tx_queue) = fields.next() else {
            continue;
        };
        let Some(_tr) = fields.next() else {
            continue;
        };
        let Some(_retrnsmt) = fields.next() else {
            continue;
        };
        let Some(uid_field) = fields.next() else {
            continue;
        };
        let Some((local_ip, local_port)) = local.split_once(':') else {
            continue;
        };
        let Some((target_ip, target_port)) = target_hex.split_once(':') else {
            continue;
        };
        if local_port != target_port {
            continue;
        }
        if local_ip != target_ip && !all_zeros(local_ip) {
            continue;
        }
        if !dest_hex.is_empty() {
            let Some((remote_ip, remote_port)) = remote.split_once(':') else {
                continue;
            };
            let Some((dest_ip, dest_port)) = dest_hex.split_once(':') else {
                continue;
            };
            if remote_port != dest_port && remote_port != "0000" {
                continue;
            }
            if remote_ip != dest_ip && !all_zeros(remote_ip) {
                continue;
            }
        }
        let Ok(uid) = uid_field.parse::<u32>() else {
            continue;
        };
        return Ok(uid);
    }
    Err(ProcessLookupError::NotFound)
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use super::*;

    static GLOBAL_LOCK: Mutex<()> = Mutex::new(());

    fn header() -> &'static str {
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    }

    fn proc_line(local: &str, remote: &str, uid: &str) -> String {
        format!(
            "   0: {local} {remote} 01 00000000:00000000 02:00000000 00000000  {uid}        0 12345 1 0000000000000000 20 4 30 10 -1\n"
        )
    }

    struct RecordingFinder {
        uid: i64,
        calls: AtomicUsize,
    }

    impl RecordingFinder {
        fn new(uid: i64) -> Self {
            Self {
                uid,
                calls: AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl ProcessFinder for RecordingFinder {
        fn find_process(
            &self,
            _network: &str,
            _src_ip: &str,
            _src_port: u16,
            _dest_ip: &str,
            _dest_port: u16,
        ) -> i64 {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.uid
        }
    }

    fn temp_proc_dir() -> tempfile::TempDir {
        tempfile::tempdir().expect("tempdir")
    }

    #[test]
    fn formats_ipv4_and_ipv6_proc_hex_addresses() {
        assert_eq!(
            format_hex_addr4("127.0.0.1".parse().unwrap(), 80),
            "0100007F:0050"
        );
        assert_eq!(
            format_hex_addr4("192.168.1.10".parse().unwrap(), 443),
            "0A01A8C0:01BB"
        );
        assert_eq!(
            format_hex_addr6("2001:db8::1".parse().unwrap(), 443),
            "B80D0120000000000000000001000000:01BB"
        );
        assert_eq!(
            format_hex_addr6("::1".parse().unwrap(), 80),
            "00000000000000000000000001000000:0050"
        );
        let mapped: Ipv6Addr = "127.0.0.1".parse::<Ipv4Addr>().unwrap().to_ipv6_mapped();
        assert_eq!(
            format_hex_addr6(mapped, 80),
            "0000000000000000FFFF00000100007F:0050"
        );
        assert_eq!(
            format_dest_hex("127.0.0.1", 80, true),
            "0000000000000000FFFF00000100007F:0050"
        );
        assert_eq!(format_dest_hex("127.0.0.1", 0, false), "");
        assert_eq!(format_dest_hex("", 80, false), "");
        assert_eq!(format_dest_hex("not-an-ip", 80, false), "");
        assert_eq!(format_dest_hex("2001:db8::2", 443, false), "");
    }

    #[test]
    fn resolves_ipv4_line_and_wildcards() -> Result<(), Box<dyn std::error::Error>> {
        let dir = temp_proc_dir();
        let tcp = dir.path().join("tcp");
        std::fs::write(
            &tcp,
            format!(
                "{}{}{}",
                header(),
                proc_line("0100007F:1F90", "0100007F:0050", "1013"),
                proc_line("0100007F:1F91", "0100007F:0051", "2000"),
            ),
        )?;
        assert_eq!(
            resolve_uid_from_proc(dir.path(), "tcp", "127.0.0.1", 8080, "127.0.0.1", 80)?,
            1013
        );
        // Wrong destination port does not match (the IPv4 fallback also misses).
        assert!(
            resolve_uid_from_proc(dir.path(), "tcp", "127.0.0.1", 8080, "127.0.0.1", 81).is_err()
        );
        // Wildcard local IP and wildcard remote IP/port.
        std::fs::write(
            &tcp,
            format!(
                "{}{}",
                header(),
                proc_line("00000000:2328", "00000000:0000", "4242"),
            ),
        )?;
        assert_eq!(
            resolve_uid_from_proc(dir.path(), "tcp", "10.1.2.3", 9000, "203.0.113.1", 443)?,
            4242
        );
        // Wildcard destination IP with a matching destination port.
        std::fs::write(
            &tcp,
            format!(
                "{}{}",
                header(),
                proc_line("0100000A:2328", "00000000:01BB", "5151"),
            ),
        )?;
        assert_eq!(
            resolve_uid_from_proc(dir.path(), "tcp", "10.0.0.1", 9000, "203.0.113.1", 443)?,
            5151
        );
        // Missing destination filter matches any remote.
        assert_eq!(
            resolve_uid_from_proc(dir.path(), "tcp", "10.0.0.1", 9000, "", 0)?,
            5151
        );
        Ok(())
    }

    #[test]
    fn resolves_ipv6_and_mapped_ipv4_fallback() -> Result<(), Box<dyn std::error::Error>> {
        let dir = temp_proc_dir();
        let tcp6 = dir.path().join("tcp6");
        let mapped_local = "0000000000000000FFFF00000100007F:1F90";
        let mapped_remote = "0000000000000000FFFF00000100007F:0050";
        std::fs::write(
            &tcp6,
            format!(
                "{}{}",
                header(),
                proc_line(mapped_local, mapped_remote, "7001")
            ),
        )?;
        // IPv4 source falls back to the IPv4-mapped entry in tcp6.
        assert_eq!(
            resolve_uid_from_proc(dir.path(), "tcp", "127.0.0.1", 8080, "127.0.0.1", 80)?,
            7001
        );

        let local6 = "B80D0120000000000000000001000000:01BB";
        let remote6 = "B80D0120000000000000000002000000:01BB";
        std::fs::write(
            &tcp6,
            format!("{}{}", header(), proc_line(local6, remote6, "7002")),
        )?;
        assert_eq!(
            resolve_uid_from_proc(dir.path(), "tcp", "2001:db8::1", 443, "2001:db8::2", 443)?,
            7002
        );
        Ok(())
    }

    #[test]
    fn selects_udp_table_and_tolerant_parsing() -> Result<(), Box<dyn std::error::Error>> {
        let dir = temp_proc_dir();
        std::fs::write(
            dir.path().join("tcp"),
            format!(
                "{}{}",
                header(),
                proc_line("0100007F:1F90", "0100007F:0050", "1111"),
            ),
        )?;
        std::fs::write(
            dir.path().join("udp"),
            format!(
                "garbage\nshort line\n{}0: 0100007F:1F90 0100007F:0050 01 0 0 0 not-a-uid 0 0\n{}",
                header(),
                proc_line("0100007F:1F90", "0100007F:0050", "2222"),
            ),
        )?;
        assert_eq!(
            resolve_uid_from_proc(dir.path(), "udp", "127.0.0.1", 8080, "127.0.0.1", 80)?,
            2222
        );
        assert_eq!(
            resolve_uid_from_proc(dir.path(), "udp", "127.0.0.1", 8080, "", 0)?,
            2222
        );
        Ok(())
    }

    #[test]
    fn malformed_input_and_missing_files_do_not_panic() -> Result<(), Box<dyn std::error::Error>> {
        let dir = temp_proc_dir();
        assert!(matches!(
            resolve_uid_from_proc(dir.path(), "tcp", "not-an-ip", 80, "", 0),
            Err(ProcessLookupError::BadInput(_))
        ));
        assert!(matches!(
            resolve_uid_from_proc(dir.path(), "icmp", "127.0.0.1", 80, "", 0),
            Err(ProcessLookupError::BadInput(_))
        ));
        assert!(matches!(
            resolve_uid_from_proc(dir.path(), "tcp", "127.0.0.1", 80, "", 0),
            Err(ProcessLookupError::Io(_))
        ));
        let long_line = format!("{}\n", "x".repeat(MAX_PROC_LINE_BYTES + 10));
        std::fs::write(
            dir.path().join("tcp"),
            format!(
                "{}{long_line}not a valid line\n{}",
                header(),
                proc_line("0100007F:1F90", "0100007F:0050", "1234"),
            ),
        )?;
        assert_eq!(
            resolve_uid_from_proc(dir.path(), "tcp", "127.0.0.1", 8080, "127.0.0.1", 80)?,
            1234
        );
        Ok(())
    }

    #[test]
    fn sdk_controls_proc_priority_and_callback_fallback() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = temp_proc_dir();
        std::fs::write(
            dir.path().join("tcp"),
            format!(
                "{}{}",
                header(),
                proc_line("0100007F:1F90", "0100007F:0050", "1000"),
            ),
        )?;

        // SDK < 30 prefers /proc and does not call the callback on success.
        let finder = RecordingFinder::new(42);
        let info = find_process_inner(
            dir.path(),
            Some(&finder),
            29,
            "tcp",
            "127.0.0.1",
            8080,
            "127.0.0.1",
            80,
        )?;
        assert_eq!(
            info,
            ProcessInfo {
                pid: 1000,
                name: "1000".into(),
                path: String::new()
            }
        );
        assert_eq!(finder.calls(), 0);

        // /proc miss falls back to the callback.
        let finder = RecordingFinder::new(42);
        let info = find_process_inner(
            dir.path(),
            Some(&finder),
            29,
            "tcp",
            "127.0.0.1",
            9999,
            "127.0.0.1",
            80,
        )?;
        assert_eq!(
            info,
            ProcessInfo {
                pid: 42,
                name: "42".into(),
                path: String::new()
            }
        );
        assert_eq!(finder.calls(), 1);

        // SDK 30+ and SDK 0 skip /proc and use the callback directly.
        for sdk in [0, 30, 31, -1] {
            let finder = RecordingFinder::new(77);
            let info = find_process_inner(
                dir.path(),
                Some(&finder),
                sdk,
                "tcp",
                "127.0.0.1",
                8080,
                "127.0.0.1",
                80,
            )?;
            assert_eq!(info.pid, 77);
            assert_eq!(info.name, "77");
            assert_eq!(finder.calls(), 1);
        }

        for (destination, port) in [("", 80), ("127.0.0.1", 0)] {
            let finder = RecordingFinder::new(77);
            let error = find_process_inner(
                dir.path(),
                Some(&finder),
                34,
                "tcp",
                "127.0.0.1",
                8080,
                destination,
                port,
            )
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("no destination for tcp 127.0.0.1:8080")
            );
            assert_eq!(finder.calls(), 0);
        }

        // Callback result of -1 is returned without an error.
        let finder = RecordingFinder::new(-1);
        let info = find_process_inner(
            dir.path(),
            Some(&finder),
            30,
            "tcp",
            "127.0.0.1",
            8080,
            "127.0.0.1",
            80,
        )?;
        assert_eq!(
            info,
            ProcessInfo {
                pid: -1,
                name: "-1".into(),
                path: String::new()
            }
        );

        // No callback: proc success can still answer; otherwise Unavailable.
        let info = find_process_inner(
            dir.path(),
            None,
            29,
            "tcp",
            "127.0.0.1",
            8080,
            "127.0.0.1",
            80,
        )?;
        assert_eq!(info.pid, 1000);
        let error = find_process_inner(
            dir.path(),
            None,
            29,
            "tcp",
            "127.0.0.1",
            9999,
            "127.0.0.1",
            80,
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "android process lookup must be registered before use"
        );
        let error = find_process_inner(
            dir.path(),
            None,
            0,
            "tcp",
            "127.0.0.1",
            8080,
            "127.0.0.1",
            80,
        )
        .unwrap_err();
        assert!(matches!(error, ProcessLookupError::Unavailable));
        Ok(())
    }

    #[test]
    fn global_hooks_register_and_unregister() {
        let _guard = GLOBAL_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                set_process_finder(None, 0);
            }
        }
        let _reset = Reset;

        set_process_finder(None, 0);
        let error = find_process("tcp", "127.0.0.1", 8080, "127.0.0.1", 80).unwrap_err();
        assert!(matches!(error, ProcessLookupError::Unavailable));
        assert_eq!(
            error.to_string(),
            "android process lookup must be registered before use"
        );

        let finder = Arc::new(RecordingFinder::new(777));
        set_process_finder(Some(finder), 30);
        let info = find_process("tcp", "127.0.0.1", 8080, "127.0.0.1", 80).unwrap();
        assert_eq!(
            info,
            ProcessInfo {
                pid: 777,
                name: "777".into(),
                path: String::new()
            }
        );

        set_process_finder(Some(Arc::new(RecordingFinder::new(-1))), 30);
        let info = find_process("tcp", "127.0.0.1", 8080, "127.0.0.1", 80).unwrap();
        assert_eq!(info.pid, -1);
        assert_eq!(info.name, "-1");
        assert!(info.path.is_empty());
    }
}
