use super::{Library, check, family, interface_ref, luid, luid_by_index, value, wide};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::windows::process::CommandExt,
    path::PathBuf,
    process::Command,
    ptr::null,
};
use windows_sys::{
    Win32::{
        Foundation::ERROR_BUFFER_OVERFLOW,
        NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
        Networking::WinSock::*,
        System::SystemInformation::GetSystemDirectoryW,
    },
    core::GUID,
};

/// Read only up, gateway-bearing adapters other than the TUN. Shared
/// resolvers remain eligible, including IPv4-mapped IPv6 entries.
pub fn physical_dns(tun_index: u32) -> io::Result<Vec<IpAddr>> {
    let tun = luid_by_index(tun_index)?;
    let mut size = 15_000u32;
    for _ in 0..4 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let mut adapter = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: the aligned buffer spans at least size bytes. All list
        // pointers returned on success point into it; copy out IPs only.
        unsafe {
            let status = GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_INCLUDE_GATEWAYS,
                null(),
                adapter,
                &mut size,
            );
            if status == ERROR_BUFFER_OVERFLOW {
                continue;
            }
            check(status)?;
            let mut servers = vec![];
            while let Some(row) = adapter.as_ref() {
                adapter = row.Next;
                if value(row.Luid) == tun
                    || row.OperStatus != IfOperStatusUp
                    || row.FirstGatewayAddress.is_null()
                {
                    continue;
                }
                let mut server = row.FirstDnsServerAddress;
                while let Some(entry) = server.as_ref() {
                    server = entry.Next;
                    let addr = entry.Address.lpSockaddr;
                    let len = entry.Address.iSockaddrLength;
                    if addr.is_null() || len < 2 {
                        continue;
                    }
                    let ip = match (*addr).sa_family {
                        AF_INET if len >= size_of::<SOCKADDR_IN>() as i32 => {
                            let ip = (*addr.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr;
                            IpAddr::V4(Ipv4Addr::from(ip.to_ne_bytes()))
                        }
                        AF_INET6 if len >= size_of::<SOCKADDR_IN6>() as i32 => {
                            let ip = (*addr.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte;
                            IpAddr::V6(Ipv6Addr::from(ip)).to_canonical()
                        }
                        _ => continue,
                    };
                    if !servers.contains(&ip) {
                        servers.push(ip);
                    }
                }
            }
            return Ok(servers);
        }
    }
    Err(io::Error::other("adapter list kept changing"))
}

fn update(id: u64, settings: &DNS_INTERFACE_SETTINGS) -> io::Result<bool> {
    let dll = Library::load("iphlpapi.dll".as_ref(), false)?;
    let Ok(symbol) = dll.symbol(c"SetInterfaceDnsSettings") else {
        return Ok(false);
    };
    type SetDns = unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32;
    let mut guid = GUID::default();
    // SAFETY: SDK prototype takes GUID by value; all settings buffers and
    // the library remain live during the synchronous call.
    unsafe {
        check(ConvertInterfaceLuidToGuid(&luid(id), &mut guid))?;
        let set: SetDns = std::mem::transmute(symbol);
        check(set(guid, settings))?;
    }
    Ok(true)
}

pub(super) fn set(id: u64, af: u16, servers: &[IpAddr]) -> io::Result<()> {
    let ips: Vec<_> = servers
        .iter()
        .filter(|&&ip| family(ip) == af)
        .map(ToString::to_string)
        .collect();
    let mut names = wide(&ips.join(","))?;
    let mut empty = [0];
    let flags = DNS_SETTING_NAMESERVER
        | DNS_SETTING_SEARCHLIST
        | if af == AF_INET6 { DNS_SETTING_IPV6 } else { 0 };
    if update(
        id,
        &DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: flags.into(),
            NameServer: names.as_mut_ptr(),
            SearchList: empty.as_mut_ptr(),
            ..Default::default()
        },
    )? {
        return Ok(());
    }
    let index = interface_ref(id)?.index;
    let family = if af == AF_INET { "ipv4" } else { "ipv6" };
    netsh(family, "set", index, "none", None)?;
    for (i, server) in ips.iter().enumerate() {
        netsh(family, "add", index, server, Some(i + 1))?;
    }
    Ok(())
}

pub(super) fn disable_registration(id: u64, dns: &[IpAddr]) -> io::Result<()> {
    if update(
        id,
        &DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: DNS_SETTING_REGISTRATION_ENABLED.into(),
            ..Default::default()
        },
    )? {
        return Ok(());
    }
    // Old netsh only applies register=none along with a server, and
    // overwrites all IPv4 servers, so reapply even after a netsh failure.
    let server = dns
        .iter()
        .find(|ip| ip.is_ipv4())
        .map(ToString::to_string)
        .unwrap_or_else(|| "127.0.0.1".into());
    let result = netsh("ipv4", "set", interface_ref(id)?.index, &server, None);
    result.and(set(id, AF_INET, dns))
}

fn netsh(
    af: &str,
    action: &str,
    index: u32,
    address: &str,
    order: Option<usize>,
) -> io::Result<()> {
    let mut path = [0; 32768];
    // SAFETY: path contains the advertised number of writable UTF-16 units.
    let len = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
    if len == 0 || len >= path.len() {
        return Err(io::Error::last_os_error());
    }
    let exe = PathBuf::from(String::from_utf16_lossy(&path[..len])).join("netsh.exe");
    let mut cmd = Command::new(exe);
    cmd.creation_flags(0x08000000)
        .args(["interface", af, action, "dnsservers"])
        .arg(format!("name={index}"));
    if let Some(position) = order {
        cmd.arg(format!("index={position}"));
    } else {
        cmd.args(["source=static", "register=none"]);
    }
    let out = cmd
        .arg(format!("address={address}"))
        .arg("validate=no")
        .output()?;
    if !out.status.success()
        || !out
            .stdout
            .iter()
            .chain(&out.stderr)
            .all(u8::is_ascii_whitespace)
    {
        return Err(io::Error::other(format!(
            "netsh {af} {action} dnsservers: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

pub(super) fn flush_cache() {
    let result = Library::load("dnsapi.dll".as_ref(), false).and_then(|dll| {
        let symbol = dll.symbol(c"DnsFlushResolverCache")?;
        // SAFETY: DnsFlushResolverCache takes no parameters and returns BOOL.
        let success = unsafe {
            std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                unsafe extern "system" fn() -> i32,
            >(symbol)()
        };
        if success == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    });
    if let Err(e) = result {
        tracing::debug!("TUN: DNS cache flush: {e}");
    }
}
