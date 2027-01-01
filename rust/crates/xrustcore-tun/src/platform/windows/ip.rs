//! IP Helper equivalents of winipcfg. Use the adapter LUID for ownership;
//! indices and aliases may change or be reused across adapter lifetimes.
use super::{WindowsOptions, check, dll::Library, monitor, wfp::Engine, wide};
use crate::{
    InterfaceRef, IpPrefix,
    platform::{
        AddressFamily, InterfaceInfo, NetworkControl, RouteInfo, SystemRoute,
        windows_plan::{best_default, policy},
    },
};
use std::{
    io,
    net::IpAddr,
    ptr::null_mut,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS},
        NetworkManagement::{
            IpHelper::*,
            Ndis::{IfOperStatusUp, NET_LUID_LH},
        },
        Networking::WinSock::*,
        System::Registry::*,
    },
    core::w,
};

mod dns;
pub use dns::physical_dns;

fn luid(value: u64) -> NET_LUID_LH {
    NET_LUID_LH { Value: value }
}

fn value(luid: NET_LUID_LH) -> u64 {
    // SAFETY: NET_LUID's Value spans the complete initialized union.
    unsafe { luid.Value }
}

pub(super) fn luid_by_index(index: u32) -> io::Result<u64> {
    let mut id = NET_LUID_LH::default();
    // SAFETY: valid output storage.
    check(unsafe { ConvertInterfaceIndexToLuid(index, &mut id) })?;
    Ok(value(id))
}

fn interface(id: u64) -> io::Result<(InterfaceInfo, bool)> {
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: luid(id),
        ..Default::default()
    };
    // SAFETY: row is initialized with the LUID and writable.
    check(unsafe { GetIfEntry2(&mut row) })?;
    let len = row
        .Alias
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(row.Alias.len());
    Ok((
        InterfaceInfo {
            index: row.InterfaceIndex,
            name: String::from_utf16_lossy(&row.Alias[..len]),
            up: row.OperStatus == IfOperStatusUp,
            loopback: row.Type == IF_TYPE_SOFTWARE_LOOPBACK,
        },
        row.Type == IF_TYPE_IEEE80211,
    ))
}

pub(super) fn interface_ref(id: u64) -> io::Result<InterfaceRef> {
    let (info, _) = interface(id)?;
    Ok(InterfaceRef {
        name: info.name,
        index: info.index,
    })
}

fn ip_interface(id: u64, family: u16) -> io::Result<MIB_IPINTERFACE_ROW> {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: family,
        InterfaceLuid: luid(id),
        ..Default::default()
    };
    // SAFETY: the family and LUID identify the requested output row.
    check(unsafe { GetIpInterfaceEntry(&mut row) })?;
    Ok(row)
}

fn set_interface(mut row: MIB_IPINTERFACE_ROW) -> io::Result<()> {
    if row.Family == AF_INET {
        row.SitePrefixLength = 0;
    }
    // SAFETY: row came from GetIpInterfaceEntry and contains no pointers.
    check(unsafe { SetIpInterfaceEntry(&mut row) })
}

fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    match ip {
        IpAddr::V4(ip) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: ip.to_bits().to_be(),
                    },
                },
                ..Default::default()
            },
        },
        IpAddr::V6(ip) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: ip.octets() },
                },
                ..Default::default()
            },
        },
    }
}

fn family(ip: IpAddr) -> u16 {
    if ip.is_ipv4() { AF_INET } else { AF_INET6 }
}

fn routes(family: u16) -> io::Result<Vec<MIB_IPFORWARD_ROW2>> {
    let mut table = null_mut();
    // SAFETY: on success the variable-length Table has NumEntries rows;
    // copy them out before freeing the IP Helper allocation exactly once.
    unsafe {
        check(GetIpForwardTable2(family, &mut table))?;
        let rows = std::slice::from_raw_parts(
            (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        )
        .to_vec();
        FreeMibTable(table.cast());
        Ok(rows)
    }
}

fn flush_routes(id: u64, family: u16) -> io::Result<()> {
    let mut result = Ok(());
    for row in routes(family)? {
        if value(row.InterfaceLuid) == id {
            // SAFETY: row is a copy from the route table for this adapter.
            if let Err(e) = check(unsafe { DeleteIpForwardEntry2(&row) }) {
                result = Err(e);
            }
        }
    }
    result
}

fn flush_addresses(id: u64, family: u16) -> io::Result<()> {
    let mut table = null_mut();
    // SAFETY: Table has NumEntries elements until FreeMibTable. Deletion
    // operates on the OS table, not this caller-owned snapshot.
    unsafe {
        check(GetUnicastIpAddressTable(family, &mut table))?;
        let rows = std::slice::from_raw_parts(
            (&raw const (*table).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(),
            (*table).NumEntries as usize,
        );
        for row in rows {
            if value(row.InterfaceLuid) == id {
                DeleteUnicastIpAddressEntry(row);
            }
        }
        FreeMibTable(table.cast());
    }
    Ok(())
}

fn route_row(id: u64, prefix: IpPrefix) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: writable row for SDK lifetime/protocol defaults.
    unsafe {
        InitializeIpForwardEntry(&mut row);
    }
    row.InterfaceLuid = luid(id);
    row.DestinationPrefix.Prefix = sockaddr(prefix.address());
    row.DestinationPrefix.PrefixLength = prefix.bits();
    row.NextHop = sockaddr(if prefix.address().is_ipv4() {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    });
    row.Metric = 0;
    row
}

fn add_route(id: u64, prefix: IpPrefix) -> io::Result<()> {
    let row = route_row(id, prefix);
    // SAFETY: valid initialized on-link route, copied during the call.
    unsafe {
        match CreateIpForwardEntry2(&row) {
            ERROR_OBJECT_ALREADY_EXISTS => check(SetIpForwardEntry2(&row)),
            status => check(status),
        }
    }
}

fn add_address(id: u64, prefix: IpPrefix) -> io::Result<()> {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: writable SDK row.
    unsafe {
        InitializeUnicastIpAddressEntry(&mut row);
    }
    row.InterfaceLuid = luid(id);
    row.Address = sockaddr(prefix.address());
    row.OnLinkPrefixLength = prefix.bits();
    row.DadState = IpDadStatePreferred;
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;
    // SAFETY: validated prefix, initialized row, no retained pointers.
    check(unsafe { CreateUnicastIpAddressEntry(&row) })
}

fn ipv6_off() -> bool {
    let mut bits = 0u32;
    let mut len = 4;
    // SAFETY: constant key names and DWORD-only output buffer.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters"),
            w!("DisabledComponents"),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&raw mut bits).cast(),
            &mut len,
        )
    };
    status == 0 && bits & 0x10 != 0
}

fn build_number() -> io::Result<u32> {
    let dll = Library::load("ntdll.dll".as_ref(), false)?;
    type Version = unsafe extern "system" fn(*mut u32, *mut u32, *mut u32);
    let mut numbers = [0; 3];
    // SAFETY: RtlGetNtVersionNumbers takes three writable ULONGs and
    // ntdll remains loaded. High bits identify the build type.
    unsafe {
        let version: Version = std::mem::transmute(dll.symbol(c"RtlGetNtVersionNumbers")?);
        version(&mut numbers[0], &mut numbers[1], &mut numbers[2]);
    }
    Ok(numbers[2] & 0x0fff_ffff)
}

fn configure(id: u64, af: u16, options: &WindowsOptions) -> io::Result<()> {
    let mut destinations = Vec::new();
    for &prefix in &options.routes {
        let masked = SystemRoute::new(prefix, 0).masked_prefix();
        if family(prefix.address()) == af && !destinations.contains(&masked) {
            destinations.push(masked);
        }
    }
    let routed = !destinations.is_empty();
    if routed {
        flush_routes(id, af)?;
        for prefix in destinations {
            add_route(id, prefix)?;
        }
    }
    let mut addresses = options
        .addresses
        .iter()
        .filter(|p| family(p.address()) == af)
        .peekable();
    let addressed = addresses.peek().is_some();
    if addressed {
        flush_addresses(id, af)?;
        for &prefix in addresses {
            add_address(id, prefix)?;
        }
    }
    let mut row = ip_interface(id, af)?;
    row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
    row.DadTransmits = 0;
    row.ManagedAddressConfigurationSupported = false;
    row.OtherStatefulConfigurationSupported = false;
    if routed || addressed {
        row.NlMtu = options.mtu as u32;
    }
    if routed {
        row.UseAutomaticMetric = false;
        row.Metric = 0;
    }
    set_interface(row)?;
    dns::set(id, af, &options.dns)
}

pub(super) struct Settings {
    id: u64,
    flush: bool,
    engine: Option<Engine>,
}

impl Settings {
    pub(super) fn apply(id: u64, options: &WindowsOptions) -> io::Result<Self> {
        if id == 0 {
            return Err(io::Error::other("Wintun returned an invalid adapter LUID"));
        }
        let off6 = ipv6_off();
        let plan = policy(
            &options.leaks,
            &options.routes,
            &options.addresses,
            &options.dns,
            off6,
            build_number()?,
        )?;
        let mut settings = Self {
            id,
            flush: !options.dns.is_empty() || !options.routes.is_empty(),
            engine: None,
        };
        for af in [AF_INET, AF_INET6] {
            for attempt in 0..=15 {
                match configure(id, af, options) {
                    Ok(()) => break,
                    Err(e) if af == AF_INET6 && off6 => {
                        tracing::warn!(
                            "TUN: ignoring IPv6 configuration error (DisabledComponents): {e}"
                        );
                        break;
                    }
                    Err(e) if e.raw_os_error() == Some(ERROR_NOT_FOUND as i32) && attempt < 15 => {
                        thread::sleep(Duration::from_secs(1))
                    }
                    Err(e) => {
                        return Err(io::Error::other(format!(
                            "configuring Wintun family {af}: {e}"
                        )));
                    }
                }
            }
        }
        if !options.addresses.is_empty()
            && let Err(e) = dns::disable_registration(id, &options.dns)
        {
            tracing::debug!("TUN: disabling DNS registration: {e}");
        }
        if !plan.filters.is_empty() {
            settings.engine = Some(Engine::install(id, &plan.filters).map_err(|e| {
                io::Error::other(format!(
                    "unable to install autoSystemWfpBlockLeak filters: {e}"
                ))
            })?);
            for server in plan.outside_dns {
                tracing::warn!("TUN: DNS server {server} outside gateway and routes is blocked");
            }
        }
        if settings.flush {
            dns::flush_cache();
        }
        Ok(settings)
    }
}

impl Drop for Settings {
    fn drop(&mut self) {
        for af in [AF_INET, AF_INET6] {
            for result in [
                flush_routes(self.id, af),
                flush_addresses(self.id, af),
                dns::set(self.id, af, &[]),
            ] {
                if let Err(e) = result {
                    tracing::warn!("TUN: cleanup of family {af}: {e}");
                }
            }
        }
        self.engine.take();
        if self.flush {
            dns::flush_cache();
        }
    }
}

#[derive(Default)]
struct Guard {
    id: u64,
    changed: Vec<u16>,
    forwarding: bool,
}

impl Guard {
    fn restore(&mut self) {
        for af in self.changed.drain(..) {
            if let Err(e) = ip_interface(self.id, af).and_then(|mut row| {
                row.WeakHostSend = true;
                set_interface(row)
            }) {
                tracing::warn!("TUN: restoring weak host send: {e}");
            }
        }
        self.forwarding = false;
    }

    fn update(&mut self, id: u64, families: &[u16]) {
        if id != self.id {
            self.restore();
            self.id = id;
        }
        if id == 0 {
            return;
        }
        let mut forwarding = false;
        for &af in families {
            let Ok(mut row) = ip_interface(id, af) else {
                continue;
            };
            forwarding |= row.ForwardingEnabled;
            if row.WeakHostSend {
                row.WeakHostSend = false;
                if let Err(e) = set_interface(row) {
                    tracing::warn!("TUN: disabling weak host send: {e}");
                } else if !self.changed.contains(&af) {
                    self.changed.push(af);
                }
            }
        }
        if forwarding && !self.forwarding {
            tracing::warn!(
                "TUN: forwarding enabled on outbound interface, Windows may ignore socket binding"
            );
        }
        self.forwarding = forwarding;
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.restore();
    }
}

struct Control {
    families: Vec<u16>,
    guard: Mutex<Guard>,
}

pub fn network_control(routes: &[IpPrefix]) -> Arc<dyn NetworkControl> {
    let families = [AF_INET, AF_INET6]
        .into_iter()
        .filter(|&af| routes.iter().any(|r| family(r.address()) == af))
        .collect();
    Arc::new(Control {
        families,
        guard: Mutex::default(),
    })
}

impl NetworkControl for Control {
    fn add_route(&self, route: &SystemRoute) -> io::Result<()> {
        add_route(luid_by_index(route.ifindex)?, route.masked_prefix())
    }
    fn delete_route(&self, route: &SystemRoute) -> io::Result<()> {
        let row = route_row(luid_by_index(route.ifindex)?, route.masked_prefix());
        // SAFETY: same initialized row key as in add_route.
        check(unsafe { DeleteIpForwardEntry2(&row) })
    }
    fn interface_by_name(&self, name: &str) -> io::Result<InterfaceInfo> {
        let alias = wide(name)?;
        let mut id = NET_LUID_LH::default();
        // SAFETY: NUL terminated alias and writable LUID output.
        check(unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut id) })?;
        Ok(interface(value(id))?.0)
    }
    fn interface_by_index(&self, index: u32) -> io::Result<InterfaceInfo> {
        Ok(interface(luid_by_index(index)?)?.0)
    }
    fn routes(&self, af: AddressFamily) -> io::Result<Vec<RouteInfo>> {
        Ok(routes(if af == AddressFamily::Ipv4 {
            AF_INET
        } else {
            AF_INET6
        })?
        .into_iter()
        .map(|row| RouteInfo {
            prefix_len: row.DestinationPrefix.PrefixLength,
            ifindex: row.InterfaceIndex,
            priority: row.Metric,
            has_destination: true,
        })
        .collect())
    }
    fn default_interface(&self, tun: u32) -> io::Result<InterfaceInfo> {
        best_default(
            tun,
            routes(AF_UNSPEC)?
                .into_iter()
                .filter(|r| r.DestinationPrefix.PrefixLength == 0)
                .filter_map(|row| {
                    let id = value(row.InterfaceLuid);
                    let (iface, wifi) = interface(id).ok()?;
                    let metric = ip_interface(id, AF_INET)
                        .or_else(|_| ip_interface(id, AF_INET6))
                        .ok()?
                        .Metric;
                    Some((iface, wifi, row.Metric, metric))
                }),
        )
    }
    fn sync_outbound(
        &self,
        interface: Option<&InterfaceInfo>,
        _auto_tun_index: Option<u32>,
    ) -> io::Result<()> {
        let id = interface
            .map(|i| luid_by_index(i.index))
            .transpose()?
            .unwrap_or(0);
        self.guard.lock().unwrap().update(id, &self.families);
        Ok(())
    }
    fn watch_routes(
        &self,
        refresh: Box<dyn Fn(io::Result<()>) + Send>,
    ) -> io::Result<Option<Box<dyn Send + Sync>>> {
        monitor::watch(refresh)
    }
}
