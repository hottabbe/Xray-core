//! Safe Linux rtnetlink client for TUN route management and interface lookup.
//!
//! No `unsafe` is used: netlink messages are encoded and parsed as plain byte
//! buffers, and socket operations go through `nix`'s safe wrappers.

use std::{
    io,
    net::IpAddr,
    os::fd::{AsFd, AsRawFd, OwnedFd},
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use nix::{
    errno::Errno,
    libc,
    poll::{PollFd, PollFlags, PollTimeout, poll},
    sys::socket::{
        AddressFamily as NixAddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType,
        bind, recv, sendto, socket,
    },
};

use super::{
    monitor::Monitor,
    routing::{AddressFamily, InterfaceInfo, NetworkControl, RouteInfo, SystemRoute},
};

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_CREATE: u16 = 0x0400;
const NLM_F_DUMP: u16 = 0x0300;

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;

const RTM_F_CLONED: u32 = 0x0200;
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_NOWHERE: u8 = 255;
const RTN_UNICAST: u8 = 1;

const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_PRIORITY: u16 = 6;
const RTA_TABLE: u16 = 15;
const FRA_SRC: u16 = 2;
const FRA_IIFNAME: u16 = 3;
const FRA_PRIORITY: u16 = 6;
const FRA_TABLE: u16 = 15;
const FRA_OIFNAME: u16 = 17;
const IFLA_IFNAME: u16 = 3;

const IFF_UP: u32 = 0x1;
const IFF_LOOPBACK: u32 = 0x8;

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

const NLMSG_HEADER_LEN: usize = 16;
const RTMSG_LEN: usize = 12;
const IFINFOMSG_LEN: usize = 16;
const NETLINK_TIMEOUT: Duration = Duration::from_secs(5);
const NETLINK_BUFFER_SIZE: usize = 64 * 1024;

static NEXT_SEQ: AtomicU32 = AtomicU32::new(1);

fn next_seq() -> u32 {
    NEXT_SEQ.fetch_add(1, Ordering::Relaxed)
}

fn align4(length: usize) -> usize {
    (length + 3) & !3
}

fn push_u16_native(buffer: &mut Vec<u8>, value: u16) {
    buffer.extend_from_slice(&value.to_ne_bytes());
}

fn push_u32_native(buffer: &mut Vec<u8>, value: u32) {
    buffer.extend_from_slice(&value.to_ne_bytes());
}

fn read_u16_native(bytes: &[u8]) -> u16 {
    u16::from_ne_bytes([bytes[0], bytes[1]])
}

fn read_u32_native(bytes: &[u8]) -> u32 {
    u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn push_attribute(buffer: &mut Vec<u8>, kind: u16, data: &[u8]) {
    let length = 4 + data.len();
    push_u16_native(buffer, length as u16);
    push_u16_native(buffer, kind);
    buffer.extend_from_slice(data);
    let padding = align4(length) - length;
    buffer.resize(buffer.len() + padding, 0);
}

fn push_u32_attribute(buffer: &mut Vec<u8>, kind: u16, value: u32) {
    push_attribute(buffer, kind, &value.to_ne_bytes());
}

fn push_header(buffer: &mut Vec<u8>, kind: u16, flags: u16, sequence: u32, payload_len: usize) {
    let length = NLMSG_HEADER_LEN + payload_len;
    push_u32_native(buffer, length as u32);
    push_u16_native(buffer, kind);
    push_u16_native(buffer, flags);
    push_u32_native(buffer, sequence);
    push_u32_native(buffer, 0);
}

fn encode_route_message(route: &SystemRoute, add: bool, sequence: u32) -> Vec<u8> {
    encode_route_in_table(route, add, sequence, u32::from(RT_TABLE_MAIN))
}

fn encode_route_in_table(route: &SystemRoute, add: bool, sequence: u32, table: u32) -> Vec<u8> {
    let family_code = match route.prefix.address() {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    };
    let mut attributes = Vec::new();
    let masked = route.masked_prefix();
    if masked.bits() != 0 {
        match masked.address() {
            IpAddr::V4(ip) => push_attribute(&mut attributes, RTA_DST, &ip.octets()),
            IpAddr::V6(ip) => push_attribute(&mut attributes, RTA_DST, &ip.octets()),
        }
    }
    push_u32_attribute(&mut attributes, RTA_PRIORITY, route.priority);
    push_u32_attribute(&mut attributes, RTA_OIF, route.ifindex);
    if table > u32::from(u8::MAX) {
        push_u32_attribute(&mut attributes, RTA_TABLE, table);
    }

    let mut message = Vec::with_capacity(NLMSG_HEADER_LEN + RTMSG_LEN + attributes.len());
    let (kind, flags) = if add {
        (
            RTM_NEWROUTE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        )
    } else {
        (RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK)
    };
    push_header(
        &mut message,
        kind,
        flags,
        sequence,
        RTMSG_LEN + attributes.len(),
    );
    message.push(family_code);
    message.push(masked.bits());
    message.push(0); // src_len
    message.push(0); // tos
    message.push(u8::try_from(table).unwrap_or(0));
    message.push(if add { RTPROT_BOOT } else { 0 });
    message.push(if add {
        RT_SCOPE_UNIVERSE
    } else {
        RT_SCOPE_NOWHERE
    });
    message.push(if add { RTN_UNICAST } else { 0 });
    push_u32_native(&mut message, 0); // flags
    message.extend_from_slice(&attributes);
    message
}

#[derive(Clone, Copy)]
enum BoundRule {
    Interface(AddressFamily),
    Source(IpAddr),
}

fn encode_bound_rule(rule: BoundRule, table: u32, name: &str, add: bool, sequence: u32) -> Vec<u8> {
    let mut attrs = Vec::new();
    push_u32_attribute(&mut attrs, FRA_TABLE, table);
    let (family, src_len) = match rule {
        BoundRule::Interface(family) => {
            let mut name = name.as_bytes().to_vec();
            name.push(0);
            push_attribute(&mut attrs, FRA_OIFNAME, &name);
            push_u32_attribute(&mut attrs, FRA_PRIORITY, 32764);
            (
                if family == AddressFamily::Ipv4 {
                    AF_INET
                } else {
                    AF_INET6
                },
                0,
            )
        }
        BoundRule::Source(ip) => {
            // Reverse path validation performs a locally scoped lookup from
            // the packet's destination. Never match forwarded source traffic.
            push_attribute(&mut attrs, FRA_IIFNAME, b"lo\0");
            push_u32_attribute(&mut attrs, FRA_PRIORITY, 32765);
            match ip {
                IpAddr::V4(ip) => {
                    push_attribute(&mut attrs, FRA_SRC, &ip.octets());
                    (AF_INET, 32)
                }
                IpAddr::V6(ip) => {
                    push_attribute(&mut attrs, FRA_SRC, &ip.octets());
                    (AF_INET6, 128)
                }
            }
        }
    };
    let mut message = Vec::new();
    let (kind, flags) = if add {
        (
            RTM_NEWRULE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        )
    } else {
        (RTM_DELRULE, NLM_F_REQUEST | NLM_F_ACK)
    };
    push_header(&mut message, kind, flags, sequence, RTMSG_LEN + attrs.len());
    // fib_rule_hdr has the same size as rtmsg. FR_ACT_TO_TBL = 1.
    message.extend_from_slice(&[family, 0, src_len, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
    message.extend_from_slice(&attrs);
    message
}

/// Private Linux routing table for sockets bound to one interface.
/// The main table and system DNS are left untouched.
pub struct BoundRoutes {
    socket: LinuxSocket,
    table: u32,
    name: String,
    routes: Vec<SystemRoute>,
    rules: Vec<BoundRule>,
}

impl BoundRoutes {
    /// Install one default per address family, an `oif` rule, and local
    /// source rules for reverse path lookups.
    /// Use only with a non-persistent interface owned by the caller.
    pub fn apply(
        interface: &crate::InterfaceRef,
        addresses: &[crate::IpPrefix],
    ) -> io::Result<Self> {
        let socket = LinuxSocket::open()?;
        // Distinct live interfaces have distinct indices, including across
        // processes. Do not reuse a pre-existing table or policy rule.
        let table = 1_000_000 + interface.index;
        let mut routes = Self {
            socket,
            table,
            name: interface.name.clone(),
            routes: Vec::new(),
            rules: Vec::new(),
        };
        for ip in [
            IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        ] {
            if addresses
                .iter()
                .any(|addr| addr.address().is_ipv4() == ip.is_ipv4())
            {
                let family = AddressFamily::of(ip);
                for (request_kind, response_kind) in
                    [(RTM_GETROUTE, RTM_NEWROUTE), (RTM_GETRULE, RTM_NEWRULE)]
                {
                    let sequence = next_seq();
                    let mut request = encode_dump_routes(family, sequence);
                    request[4..6].copy_from_slice(&request_kind.to_ne_bytes());
                    routes
                        .socket
                        .dump(&request, sequence, response_kind, |payload| {
                            if let Some(attrs) = payload.get(RTMSG_LEN..)
                                && parse_attributes(attrs)?.iter().any(|&(kind, bytes)| {
                                    kind == RTA_TABLE
                                        && bytes.len() == 4
                                        && read_u32_native(bytes) == table
                                })
                            {
                                return Err(io::Error::new(
                                    io::ErrorKind::AlreadyExists,
                                    "TUN routing table is already in use",
                                ));
                            }
                            Ok(())
                        })?;
                }
                let prefix = crate::IpPrefix::new(ip, 0).map_err(io::Error::other)?;
                let route = SystemRoute::new(prefix, interface.index);
                let sequence = next_seq();
                routes.socket.request(
                    &encode_route_in_table(&route, true, sequence, table),
                    sequence,
                )?;
                routes.routes.push(route);
                routes.add_rule(BoundRule::Interface(family))?;
            }
        }
        for addr in addresses {
            routes.add_rule(BoundRule::Source(addr.address()))?;
        }
        Ok(routes)
    }

    fn add_rule(&mut self, rule: BoundRule) -> io::Result<()> {
        let sequence = next_seq();
        let message = encode_bound_rule(rule, self.table, &self.name, true, sequence);
        self.socket.request(&message, sequence)?;
        self.rules.push(rule);
        Ok(())
    }
}

impl Drop for BoundRoutes {
    fn drop(&mut self) {
        for &rule in self.rules.iter().rev() {
            let sequence = next_seq();
            let message = encode_bound_rule(rule, self.table, &self.name, false, sequence);
            let _ = self.socket.request(&message, sequence);
        }
        for route in self.routes.iter().rev() {
            let sequence = next_seq();
            let message = encode_route_in_table(route, false, sequence, self.table);
            let _ = self.socket.request(&message, sequence);
        }
    }
}
fn encode_dump_links(sequence: u32) -> Vec<u8> {
    let mut message = Vec::with_capacity(NLMSG_HEADER_LEN + IFINFOMSG_LEN);
    push_header(
        &mut message,
        RTM_GETLINK,
        NLM_F_REQUEST | NLM_F_DUMP,
        sequence,
        IFINFOMSG_LEN,
    );
    message.resize(message.len() + IFINFOMSG_LEN, 0);
    message
}

fn encode_dump_routes(family: AddressFamily, sequence: u32) -> Vec<u8> {
    let mut message = Vec::with_capacity(NLMSG_HEADER_LEN + RTMSG_LEN);
    push_header(
        &mut message,
        RTM_GETROUTE,
        NLM_F_REQUEST | NLM_F_DUMP,
        sequence,
        RTMSG_LEN,
    );
    message.push(match family {
        AddressFamily::Ipv4 => AF_INET,
        AddressFamily::Ipv6 => AF_INET6,
    });
    message.resize(message.len() + RTMSG_LEN - 1, 0);
    message
}

struct Message<'a> {
    kind: u16,
    sequence: u32,
    payload: &'a [u8],
}

fn parse_messages(buffer: &[u8]) -> io::Result<Vec<Message<'_>>> {
    let mut messages = Vec::new();
    let mut offset = 0usize;
    while offset < buffer.len() {
        if buffer.len() - offset < NLMSG_HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated netlink header",
            ));
        }
        let length = read_u32_native(&buffer[offset..]) as usize;
        if length < NLMSG_HEADER_LEN || length > buffer.len() - offset {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid netlink message length",
            ));
        }
        let kind = read_u16_native(&buffer[offset + 4..]);
        let sequence = read_u32_native(&buffer[offset + 8..]);
        let payload = &buffer[offset + NLMSG_HEADER_LEN..offset + length];
        messages.push(Message {
            kind,
            sequence,
            payload,
        });
        let step = align4(length);
        if step > buffer.len() - offset {
            break;
        }
        offset += step;
    }
    Ok(messages)
}

fn parse_error(payload: &[u8]) -> io::Result<()> {
    if payload.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated netlink error message",
        ));
    }
    let code = read_u32_native(&payload[..4]) as i32;
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(-code))
    }
}

fn parse_attributes(mut data: &[u8]) -> io::Result<Vec<(u16, &[u8])>> {
    let mut attributes = Vec::new();
    while data.len() >= 4 {
        let length = read_u16_native(&data[..2]) as usize;
        if length < 4 || length > data.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid netlink attribute length",
            ));
        }
        let kind = read_u16_native(&data[2..4]);
        attributes.push((kind, &data[4..length]));
        let step = align4(length);
        if step > data.len() {
            break;
        }
        data = &data[step..];
    }
    Ok(attributes)
}

fn parse_link(payload: &[u8]) -> io::Result<Option<InterfaceInfo>> {
    if payload.len() < IFINFOMSG_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated ifinfomsg",
        ));
    }
    let index = read_u32_native(&payload[4..8]);
    let flags = read_u32_native(&payload[8..12]);
    let mut name = None;
    for (kind, value) in parse_attributes(&payload[IFINFOMSG_LEN..])? {
        if kind == IFLA_IFNAME {
            let end = value
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(value.len());
            name = std::str::from_utf8(&value[..end]).ok().map(str::to_owned);
        }
    }
    let Some(name) = name else {
        return Ok(None);
    };
    Ok(Some(InterfaceInfo {
        index,
        name,
        up: flags & IFF_UP != 0,
        loopback: flags & IFF_LOOPBACK != 0,
    }))
}

fn parse_route(payload: &[u8], expected_family: AddressFamily) -> io::Result<Option<RouteInfo>> {
    if payload.len() < RTMSG_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated rtmsg",
        ));
    }
    let family = match payload[0] {
        AF_INET => AddressFamily::Ipv4,
        AF_INET6 => AddressFamily::Ipv6,
        _ => return Ok(None),
    };
    if family != expected_family {
        return Ok(None);
    }
    let prefix_len = payload[1];
    let table = payload[4];
    let flags = read_u32_native(&payload[8..12]);
    if flags & RTM_F_CLONED != 0 {
        return Ok(None);
    }
    // Go RouteListFilteredIter ignores routes outside the main table.
    if table != RT_TABLE_MAIN {
        return Ok(None);
    }
    let mut ifindex = 0u32;
    let mut priority = 0u32;
    let mut has_destination = false;
    for (kind, value) in parse_attributes(&payload[RTMSG_LEN..])? {
        match kind {
            RTA_DST => has_destination = true,
            RTA_OIF if value.len() >= 4 => ifindex = read_u32_native(value),
            RTA_PRIORITY if value.len() >= 4 => priority = read_u32_native(value),
            RTA_TABLE if value.len() >= 4 && read_u32_native(value) != u32::from(RT_TABLE_MAIN) => {
                return Ok(None);
            }
            _ => {}
        }
    }
    Ok(Some(RouteInfo {
        prefix_len,
        ifindex,
        priority,
        has_destination,
    }))
}

struct LinuxSocket {
    fd: OwnedFd,
}

impl LinuxSocket {
    fn open() -> io::Result<Self> {
        Self::open_groups(0)
    }

    fn open_groups(groups: u32) -> io::Result<Self> {
        let fd = socket(
            NixAddressFamily::Netlink,
            SockType::Raw,
            SockFlag::SOCK_CLOEXEC,
            SockProtocol::NetlinkRoute,
        )
        .map_err(io::Error::from)?;
        bind(fd.as_raw_fd(), &NetlinkAddr::new(0, groups)).map_err(io::Error::from)?;
        Ok(Self { fd })
    }

    fn send(&self, message: &[u8]) -> io::Result<()> {
        let kernel = NetlinkAddr::new(0, 0);
        loop {
            match sendto(self.fd.as_raw_fd(), message, &kernel, MsgFlags::empty()) {
                Ok(sent) if sent == message.len() => return Ok(()),
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short rtnetlink write",
                    ));
                }
                Err(Errno::EINTR) => continue,
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn wait_readable(&self, deadline: Instant) -> io::Result<()> {
        let now = Instant::now();
        let Some(remaining) = deadline.checked_duration_since(now) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "rtnetlink response timeout",
            ));
        };
        let millis = u16::try_from(remaining.as_millis()).unwrap_or(u16::MAX);
        let mut fds = [PollFd::new(self.fd.as_fd(), PollFlags::POLLIN)];
        loop {
            match poll(&mut fds, PollTimeout::from(millis)) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "rtnetlink response timeout",
                    ));
                }
                Ok(_) => return Ok(()),
                Err(Errno::EINTR) => {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "rtnetlink response timeout",
                        ));
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            match recv(self.fd.as_raw_fd(), buffer, MsgFlags::empty()) {
                Ok(size) => return Ok(size),
                Err(Errno::EINTR) => continue,
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn request(&self, message: &[u8], sequence: u32) -> io::Result<()> {
        self.send(message)?;
        let deadline = Instant::now() + NETLINK_TIMEOUT;
        let mut buffer = vec![0u8; 16 * 1024];
        loop {
            self.wait_readable(deadline)?;
            let size = self.receive(&mut buffer)?;
            for message in parse_messages(&buffer[..size])? {
                if message.sequence != sequence {
                    continue;
                }
                match message.kind {
                    NLMSG_ERROR => {
                        parse_error(message.payload)?;
                        return Ok(());
                    }
                    NLMSG_DONE => return Ok(()),
                    _ => {}
                }
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "rtnetlink acknowledgement timeout",
                ));
            }
        }
    }

    fn dump(
        &self,
        request: &[u8],
        sequence: u32,
        wanted_kind: u16,
        mut callback: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        self.send(request)?;
        let deadline = Instant::now() + NETLINK_TIMEOUT;
        let mut buffer = vec![0u8; NETLINK_BUFFER_SIZE];
        loop {
            self.wait_readable(deadline)?;
            let size = self.receive(&mut buffer)?;
            for message in parse_messages(&buffer[..size])? {
                if message.sequence != sequence {
                    continue;
                }
                match message.kind {
                    NLMSG_DONE => return Ok(()),
                    NLMSG_ERROR => {
                        parse_error(message.payload)?;
                        return Ok(());
                    }
                    kind if kind == wanted_kind => callback(message.payload)?,
                    _ => {}
                }
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "rtnetlink dump timeout",
                ));
            }
        }
    }
}

/// Linux rtnetlink backend implementing [`NetworkControl`].
pub(super) struct LinuxNetlink {
    socket: Mutex<LinuxSocket>,
}

impl std::fmt::Debug for LinuxNetlink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxNetlink").finish_non_exhaustive()
    }
}

impl LinuxNetlink {
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self {
            socket: Mutex::new(LinuxSocket::open()?),
        })
    }

    fn socket(&self) -> MutexGuard<'_, LinuxSocket> {
        // The monitor and runtime share this request socket. Only the owner
        // of a request may read its replies from the kernel.
        self.socket
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn links(&self) -> io::Result<Vec<InterfaceInfo>> {
        let sequence = next_seq();
        let request = encode_dump_links(sequence);
        let mut links = Vec::new();
        self.socket()
            .dump(&request, sequence, RTM_NEWLINK, |payload| {
                if let Some(link) = parse_link(payload)? {
                    links.push(link);
                }
                Ok(())
            })?;
        Ok(links)
    }
}

impl NetworkControl for LinuxNetlink {
    fn add_route(&self, route: &SystemRoute) -> io::Result<()> {
        let sequence = next_seq();
        let message = encode_route_message(route, true, sequence);
        self.socket().request(&message, sequence)
    }

    fn delete_route(&self, route: &SystemRoute) -> io::Result<()> {
        let sequence = next_seq();
        let message = encode_route_message(route, false, sequence);
        self.socket().request(&message, sequence)
    }

    fn interface_by_name(&self, name: &str) -> io::Result<InterfaceInfo> {
        self.links()?
            .into_iter()
            .find(|interface| interface.name == name)
            .ok_or_else(|| io::Error::other(format!("interface {name:?} not found")))
    }

    fn interface_by_index(&self, index: u32) -> io::Result<InterfaceInfo> {
        self.links()?
            .into_iter()
            .find(|interface| interface.index == index)
            .ok_or_else(|| io::Error::other(format!("interface index {index} not found")))
    }

    fn routes(&self, family: AddressFamily) -> io::Result<Vec<RouteInfo>> {
        let sequence = next_seq();
        let request = encode_dump_routes(family, sequence);
        let mut routes = Vec::new();
        self.socket()
            .dump(&request, sequence, RTM_NEWROUTE, |payload| {
                if let Some(route) = parse_route(payload, family)? {
                    routes.push(route);
                }
                Ok(())
            })?;
        Ok(routes)
    }

    fn watch_routes(
        &self,
        refresh: Box<dyn Fn(io::Result<()>) + Send>,
    ) -> io::Result<Option<Box<dyn Send + Sync>>> {
        let groups = libc::RTMGRP_LINK | libc::RTMGRP_IPV4_ROUTE | libc::RTMGRP_IPV6_ROUTE;
        let socket = LinuxSocket::open_groups(groups as u32)?;
        Ok(Some(Box::new(Monitor::spawn(socket.fd, refresh)?)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IpPrefix;
    use std::net::Ipv6Addr;

    #[tokio::test]
    #[ignore = "requires Linux iproute2, /dev/net/tun and CAP_NET_ADMIN in an isolated netns"]
    async fn watches_kernel_route_and_link_changes() {
        use std::{process::Command, sync::mpsc};

        let tun = crate::NativeTun::create("xrtmwatch", 1400, &[], true).unwrap();
        let control = super::super::system_network_control().unwrap();
        let link = control.interface_by_name("xrtmwatch").unwrap();
        let (tx, rx) = mpsc::channel();
        let watcher = control.clone();
        let monitor = control
            .watch_routes(Box::new(move |event| {
                let state = event.and_then(|()| {
                    let link = watcher.interface_by_name("xrtmwatch")?;
                    let routes = watcher.routes(AddressFamily::Ipv4)?;
                    let has_route = routes
                        .iter()
                        .any(|route| route.ifindex == link.index && route.prefix_len == 32);
                    Ok((link.up, has_route))
                });
                let _ = tx.send(state);
            }))
            .unwrap()
            .unwrap();
        let wait_for = |expected| {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let state = rx
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .unwrap()
                    .unwrap();
                if state == expected {
                    break;
                }
            }
        };
        wait_for((true, false));
        let route = route("198.18.170.1/32", link.index);
        control.add_route(&route).unwrap();
        wait_for((true, true));
        control.delete_route(&route).unwrap();
        wait_for((true, false));
        assert!(
            Command::new("ip")
                .args(["link", "set", "dev", "xrtmwatch", "down"])
                .status()
                .unwrap()
                .success()
        );
        wait_for((false, false));
        drop(monitor);
        drop(tun);
    }

    fn route(prefix: &str, ifindex: u32) -> SystemRoute {
        SystemRoute::new(prefix.parse::<IpPrefix>().unwrap(), ifindex)
    }

    fn attribute_payload(message: &[u8], wanted: u16) -> Option<Vec<u8>> {
        let payload = &message[NLMSG_HEADER_LEN + RTMSG_LEN..];
        for (kind, value) in parse_attributes(payload).unwrap() {
            if kind == wanted {
                return Some(value.to_vec());
            }
        }
        None
    }

    #[test]
    fn encodes_device_scoped_routes_without_using_main_table() {
        let route = route("::/0", 11);
        let table = 1_000_011;
        let add = encode_route_in_table(&route, true, 1, table);
        let (_, payload) = add.split_at(NLMSG_HEADER_LEN);
        assert_eq!(payload[4], 0);
        assert_eq!(
            attribute_payload(&add, RTA_TABLE),
            Some(table.to_ne_bytes().to_vec())
        );
        assert_eq!(
            attribute_payload(&add, RTA_OIF),
            Some(11_u32.to_ne_bytes().to_vec())
        );
        assert_eq!(attribute_payload(&add, RTA_DST), None);
        let selector = BoundRule::Interface(AddressFamily::Ipv6);
        let rule = encode_bound_rule(selector, table, "wg0", true, 2);
        assert_eq!(read_u16_native(&rule[4..]), RTM_NEWRULE);
        assert_eq!(
            &rule[NLMSG_HEADER_LEN..NLMSG_HEADER_LEN + 8],
            &[AF_INET6, 0, 0, 0, 0, 0, 0, 1]
        );
        assert_eq!(
            attribute_payload(&rule, FRA_OIFNAME).as_deref(),
            Some(b"wg0\0".as_slice())
        );
        assert_eq!(
            attribute_payload(&rule, FRA_TABLE),
            Some(table.to_ne_bytes().to_vec())
        );
        let delete = encode_bound_rule(selector, table, "wg0", false, 3);
        assert_eq!(read_u16_native(&delete[4..]), RTM_DELRULE);
        let selector = BoundRule::Source("10.7.0.2".parse().unwrap());
        let source = encode_bound_rule(selector, table, "wg0", true, 4);
        assert_eq!(
            &source[NLMSG_HEADER_LEN..NLMSG_HEADER_LEN + 3],
            &[AF_INET, 0, 32]
        );
        assert_eq!(attribute_payload(&source, FRA_SRC), Some(vec![10, 7, 0, 2]));
        assert_eq!(
            attribute_payload(&source, FRA_IIFNAME).as_deref(),
            Some(b"lo\0".as_slice())
        );
    }

    #[test]
    fn encodes_ipv4_and_ipv6_route_requests() {
        let add = encode_route_message(&route("192.168.1.7/24", 9), true, 42);
        assert_eq!(read_u32_native(&add[0..4]) as usize, add.len());
        assert_eq!(read_u16_native(&add[4..6]), RTM_NEWROUTE);
        assert_eq!(
            read_u16_native(&add[6..8]),
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
        );
        assert_eq!(read_u32_native(&add[8..12]), 42);
        assert_eq!(add[NLMSG_HEADER_LEN], AF_INET);
        assert_eq!(add[NLMSG_HEADER_LEN + 1], 24);
        assert_eq!(add[NLMSG_HEADER_LEN + 4], RT_TABLE_MAIN);
        assert_eq!(add[NLMSG_HEADER_LEN + 5], RTPROT_BOOT);
        assert_eq!(add[NLMSG_HEADER_LEN + 6], RT_SCOPE_UNIVERSE);
        assert_eq!(add[NLMSG_HEADER_LEN + 7], RTN_UNICAST);
        assert_eq!(attribute_payload(&add, RTA_DST), Some(vec![192, 168, 1, 0]));
        assert_eq!(
            attribute_payload(&add, RTA_PRIORITY),
            Some(1u32.to_ne_bytes().to_vec())
        );
        assert_eq!(
            attribute_payload(&add, RTA_OIF),
            Some(9u32.to_ne_bytes().to_vec())
        );

        let add6 = encode_route_message(&route("2001:db8::1/64", 3), true, 43);
        assert_eq!(add6[NLMSG_HEADER_LEN], AF_INET6);
        assert_eq!(add6[NLMSG_HEADER_LEN + 1], 64);
        let expected = "2001:db8::".parse::<Ipv6Addr>().unwrap().octets().to_vec();
        assert_eq!(attribute_payload(&add6, RTA_DST), Some(expected));

        let delete = encode_route_message(&route("192.168.1.0/24", 9), false, 44);
        assert_eq!(read_u16_native(&delete[4..6]), RTM_DELROUTE);
        assert_eq!(read_u16_native(&delete[6..8]), NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(delete[NLMSG_HEADER_LEN + 4], RT_TABLE_MAIN);
        assert_eq!(delete[NLMSG_HEADER_LEN + 5], 0);
        assert_eq!(delete[NLMSG_HEADER_LEN + 6], RT_SCOPE_NOWHERE);
        assert_eq!(delete[NLMSG_HEADER_LEN + 7], 0);
        assert_eq!(
            attribute_payload(&delete, RTA_OIF),
            Some(9u32.to_ne_bytes().to_vec())
        );
    }

    #[test]
    fn encodes_dump_requests_and_parses_ack_errors() {
        let links = encode_dump_links(7);
        assert_eq!(read_u16_native(&links[4..6]), RTM_GETLINK);
        assert_eq!(read_u16_native(&links[6..8]), NLM_F_REQUEST | NLM_F_DUMP);
        assert_eq!(links.len(), NLMSG_HEADER_LEN + IFINFOMSG_LEN);

        let routes = encode_dump_routes(AddressFamily::Ipv6, 8);
        assert_eq!(read_u16_native(&routes[4..6]), RTM_GETROUTE);
        assert_eq!(routes[NLMSG_HEADER_LEN], AF_INET6);
        assert_eq!(routes.len(), NLMSG_HEADER_LEN + RTMSG_LEN);

        let mut ack = Vec::new();
        push_header(&mut ack, NLMSG_ERROR, 0, 5, 4);
        push_u32_native(&mut ack, 0);
        let parsed = parse_messages(&ack).unwrap();
        assert_eq!(parsed.len(), 1);
        assert!(parse_error(parsed[0].payload).is_ok());

        let mut error = Vec::new();
        push_header(&mut error, NLMSG_ERROR, 0, 5, 4);
        push_u32_native(
            &mut error,
            (-i32::from(Errno::ENOENT as i16)).cast_unsigned(),
        );
        let parsed = parse_messages(&error).unwrap();
        let err = parse_error(parsed[0].payload).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(Errno::ENOENT as i32));
    }

    #[test]
    fn parses_link_and_route_messages() {
        let mut link = Vec::new();
        let mut payload = vec![0u8; IFINFOMSG_LEN];
        payload[0] = 0;
        payload[4..8].copy_from_slice(&12u32.to_ne_bytes());
        payload[8..12].copy_from_slice(&(IFF_UP | IFF_LOOPBACK).to_ne_bytes());
        push_attribute(&mut payload, IFLA_IFNAME, b"eth0\0");
        push_header(&mut link, RTM_NEWLINK, 0, 1, payload.len());
        link.extend_from_slice(&payload);
        let parsed = parse_messages(&link).unwrap();
        let info = parse_link(parsed[0].payload).unwrap().unwrap();
        assert_eq!(info.index, 12);
        assert_eq!(info.name, "eth0");
        assert!(info.up);
        assert!(info.loopback);

        let mut payload = vec![0u8; RTMSG_LEN];
        payload[0] = AF_INET;
        payload[1] = 0;
        payload[4] = RT_TABLE_MAIN;
        payload[8..12].copy_from_slice(&0u32.to_ne_bytes());
        push_u32_attribute(&mut payload, RTA_OIF, 2);
        push_u32_attribute(&mut payload, RTA_PRIORITY, 100);
        let parsed = parse_route(&payload, AddressFamily::Ipv4).unwrap().unwrap();
        assert_eq!(
            parsed,
            RouteInfo {
                prefix_len: 0,
                ifindex: 2,
                priority: 100,
                has_destination: false,
            }
        );
        assert!(
            parse_route(&payload, AddressFamily::Ipv6)
                .unwrap()
                .is_none()
        );

        // Non-main tables and cloned routes are ignored, as in Go.
        payload[4] = 100;
        assert!(
            parse_route(&payload, AddressFamily::Ipv4)
                .unwrap()
                .is_none()
        );
        payload[4] = RT_TABLE_MAIN;
        payload[8..12].copy_from_slice(&RTM_F_CLONED.to_ne_bytes());
        assert!(
            parse_route(&payload, AddressFamily::Ipv4)
                .unwrap()
                .is_none()
        );

        // Destination present with prefix length set.
        let mut payload = vec![0u8; RTMSG_LEN];
        payload[0] = AF_INET6;
        payload[1] = 64;
        payload[4] = RT_TABLE_MAIN;
        push_attribute(&mut payload, RTA_DST, &[0u8; 16]);
        let parsed = parse_route(&payload, AddressFamily::Ipv6).unwrap().unwrap();
        assert!(parsed.has_destination);
        assert_eq!(parsed.prefix_len, 64);
    }

    #[test]
    fn rejects_malformed_netlink_messages() {
        assert!(parse_messages(&[0u8; 8]).is_err());
        let mut truncated = Vec::new();
        push_header(&mut truncated, RTM_NEWLINK, 0, 1, 32);
        assert!(parse_messages(&truncated).is_err());

        let mut bad_attr = vec![0u8; RTMSG_LEN];
        bad_attr[0] = AF_INET;
        bad_attr[4] = RT_TABLE_MAIN;
        bad_attr.extend_from_slice(&[3, 0, 1, 0]); // length 3 is invalid
        assert!(parse_route(&bad_attr, AddressFamily::Ipv4).is_err());

        let mut current = Vec::new();
        push_header(&mut current, RTM_NEWROUTE, 0, 1, 4);
        current.extend_from_slice(&[0; 4]);
        assert!(parse_route(&current[NLMSG_HEADER_LEN..], AddressFamily::Ipv4).is_err());
    }

    #[test]
    #[ignore = "requires Linux rtnetlink (read-only)"]
    fn reads_links_and_routes_from_kernel() {
        let control = LinuxNetlink::new().unwrap();
        let links = control.links().unwrap();
        assert!(links.iter().any(|link| link.loopback && link.up));
        let routes = control.routes(AddressFamily::Ipv4).unwrap();
        assert!(routes.iter().any(|route| route.prefix_len == 0));
        assert!(control.interface_by_index(1).unwrap().loopback);
    }
}
