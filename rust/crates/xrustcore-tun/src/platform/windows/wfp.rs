use super::{check, wide};
use crate::platform::windows_plan::{Condition, Filter, Weight};
use std::{
    io,
    mem::offset_of,
    net::IpAddr,
    os::windows::ffi::OsStrExt,
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::{
        Foundation::{HANDLE, LocalFree},
        NetworkManagement::WindowsFilteringPlatform::*,
        Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        },
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::{GUID, w},
};
use xrustcore_util::Uuid;

// Verify the SDK projections against fwpmtypes.h, including union alignment.
const _: () = {
    let wide = size_of::<usize>() == 8;
    assert!(size_of::<FWPM_FILTER0>() == if wide { 200 } else { 152 });
    assert!(offset_of!(FWPM_FILTER0, action) == if wide { 128 } else { 88 });
    assert!(offset_of!(FWPM_FILTER0, filterId) == if wide { 176 } else { 136 });
    assert!(size_of::<FWPM_FILTER_CONDITION0>() == if wide { 40 } else { 28 });
    assert!(size_of::<FWPM_SESSION0>() == if wide { 72 } else { 48 });
    assert!(size_of::<FWPM_SUBLAYER0>() == if wide { 72 } else { 44 });
    assert!(size_of::<FWP_V6_ADDR_AND_MASK>() == 17);
    assert!(size_of::<FWP_RANGE0>() == if wide { 32 } else { 16 });
};

pub(super) struct Engine(usize);

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: sole owner of this dynamic session and all its filters.
        unsafe {
            FwpmEngineClose0(self.0 as HANDLE);
        }
    }
}

impl Engine {
    pub(super) fn install(luid: u64, filters: &[Filter]) -> io::Result<Self> {
        let engine = Self::begin()?;
        let handle = engine.0 as HANDLE;
        let result = engine.add(luid, filters).and_then(|_| {
            // SAFETY: the engine owns a live write transaction.
            check(unsafe { FwpmTransactionCommit0(handle) })
        });
        if let Err(error) = result {
            // SAFETY: handle is live and no filter additions are pending.
            unsafe {
                FwpmTransactionAbort0(handle);
            }
            return Err(error);
        }
        Ok(engine)
    }

    fn begin() -> io::Result<Self> {
        let mut session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        session.displayData.name = w!("Xray TUN").cast_mut();
        let mut handle = null_mut();
        // SAFETY: local engine, default credentials; session and output live
        // through open. Zero timeout selects the finite BFE default.
        check(unsafe {
            FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle)
        })?;
        let engine = Self(handle as usize);
        // SAFETY: handle was just opened and is owned by engine.
        check(unsafe { FwpmTransactionBegin0(handle, 0) })?;
        Ok(engine)
    }

    fn add(&self, mut luid: u64, filters: &[Filter]) -> io::Result<()> {
        let exe: Vec<_> = std::env::current_exe()?
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        let mut app = null_mut();
        // SAFETY: NUL terminated path and writable blob pointer.
        check(unsafe { FwpmGetAppIdFromFileName0(exe.as_ptr(), &mut app) })?;
        let mut ids = Identities {
            app,
            sd: Default::default(),
        };
        if filters
            .iter()
            .any(|f| f.conditions.contains(&Condition::DnsService))
        {
            // NT SERVICE\Dnscache, FWP_ACTRL_MATCH_FILTER and READ_CONTROL.
            let sddl = w!(
                "O:SYG:SYD:(A;;CCRC;;;S-1-5-80-859482183-879914841-863379149-1145462774-2388618682)"
            );
            let mut sd = null_mut();
            // SAFETY: static SDDL, both outputs valid; LocalFree in Drop.
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl,
                    SDDL_REVISION_1,
                    &mut sd,
                    &mut ids.sd.size,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            ids.sd.data = sd.cast();
        }
        let key = GUID::from_u128(u128::from_be_bytes(*Uuid::new_v4()?.as_bytes()));
        let mut layer = FWPM_SUBLAYER0 {
            subLayerKey: key,
            weight: u16::MAX,
            ..Default::default()
        };
        layer.displayData.name = w!("Xray TUN").cast_mut();
        // SAFETY: WFP copies the layer during the call, using its default ACL.
        check(unsafe { FwpmSubLayerAdd0(self.0 as HANDLE, &layer, null_mut()) })?;
        for rule in filters {
            let mut name = wide(&format!("Xray TUN: {}", rule.name))?;
            let mut storage: Vec<_> = rule.conditions.iter().map(|_| Storage::default()).collect();
            let mut conditions: Vec<_> = rule
                .conditions
                .iter()
                .zip(&mut storage)
                .map(|(&c, s)| s.encode(c, &raw mut luid, &ids))
                .collect();
            let mut filter = FWPM_FILTER0 {
                layerKey: match (rule.ipv6, rule.outbound) {
                    (false, true) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    (false, false) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                    (true, true) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    (true, false) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                },
                subLayerKey: key,
                weight: FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 {
                        uint8: rule.weight as u8,
                    },
                },
                numFilterConditions: conditions
                    .len()
                    .try_into()
                    .map_err(|_| io::ErrorKind::InvalidInput)?,
                filterCondition: if conditions.is_empty() {
                    null_mut()
                } else {
                    conditions.as_mut_ptr()
                },
                ..Default::default()
            };
            filter.displayData.name = name.as_mut_ptr();
            filter.action.r#type = if rule.weight.permit() {
                FWP_ACTION_PERMIT
            } else {
                FWP_ACTION_BLOCK
            };
            // Hard permit only our outbound connects. Incoming traffic still
            // has to pass lower sublayers such as Windows Firewall.
            if rule.weight == Weight::Xray && rule.outbound {
                filter.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
            }
            // SAFETY: storage, identities, name, LUID and conditions stay in
            // place until the synchronous RPC has copied the whole filter.
            check(unsafe { FwpmFilterAdd0(self.0 as HANDLE, &filter, null_mut(), null_mut()) })
                .map_err(|e| io::Error::other(format!("FwpmFilterAdd0 ({}): {e}", rule.name)))?;
        }
        Ok(())
    }
}

struct Identities {
    app: *mut FWP_BYTE_BLOB,
    sd: FWP_BYTE_BLOB,
}

impl Drop for Identities {
    fn drop(&mut self) {
        // SAFETY: the app blob and optional SD are owned allocations from
        // FwpmGetAppIdFromFileName0 and ConvertStringSecurityDescriptor.
        unsafe {
            FwpmFreeMemory0((&raw mut self.app).cast());
            if !self.sd.data.is_null() {
                LocalFree(self.sd.data.cast());
            }
        }
    }
}

#[derive(Default)]
struct Storage {
    range: FWP_RANGE0,
    v4: FWP_V4_ADDR_AND_MASK,
    v6: FWP_V6_ADDR_AND_MASK,
    bytes: FWP_BYTE_ARRAY16,
}

impl Storage {
    fn encode(&mut self, c: Condition, luid: *mut u64, ids: &Identities) -> FWPM_FILTER_CONDITION0 {
        use Condition::*;
        use FWP_CONDITION_VALUE0_0 as Value;
        let mut comparison = FWP_MATCH_EQUAL;
        let (field, kind, value) = match c {
            Application => (
                FWPM_CONDITION_ALE_APP_ID,
                FWP_BYTE_BLOB_TYPE,
                Value { byteBlob: ids.app },
            ),
            DnsService => (
                FWPM_CONDITION_ALE_USER_ID,
                FWP_SECURITY_DESCRIPTOR_TYPE,
                Value {
                    sd: (&raw const ids.sd).cast_mut(),
                },
            ),
            Loopback => {
                comparison = FWP_MATCH_FLAGS_ALL_SET;
                (
                    FWPM_CONDITION_FLAGS,
                    FWP_UINT32,
                    Value {
                        uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                    },
                )
            }
            LocalInterface => (
                FWPM_CONDITION_IP_LOCAL_INTERFACE,
                FWP_UINT64,
                Value { uint64: luid },
            ),
            NextHop => (
                FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
                FWP_UINT64,
                Value { uint64: luid },
            ),
            Arrival => (
                FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
                FWP_UINT64,
                Value { uint64: luid },
            ),
            Protocol(uint8) => (FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, Value { uint8 }),
            LocalPort(uint16) => (FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, Value { uint16 }),
            RemotePort(uint16) => (FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, Value { uint16 }),
            Range(lo, hi) => {
                comparison = FWP_MATCH_RANGE;
                let port = |uint16| FWP_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_VALUE0_0 { uint16 },
                };
                self.range = FWP_RANGE0 {
                    valueLow: port(lo),
                    valueHigh: port(hi),
                };
                (
                    FWPM_CONDITION_IP_REMOTE_PORT,
                    FWP_RANGE_TYPE,
                    Value {
                        rangeValue: &mut self.range,
                    },
                )
            }
            Remote(p) => match p.address() {
                IpAddr::V4(ip) => {
                    self.v4 = FWP_V4_ADDR_AND_MASK {
                        addr: ip.to_bits(),
                        mask: u32::MAX.checked_shl(32 - u32::from(p.bits())).unwrap_or(0),
                    };
                    (
                        FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        FWP_V4_ADDR_MASK,
                        Value {
                            v4AddrMask: &mut self.v4,
                        },
                    )
                }
                IpAddr::V6(ip) => {
                    self.v6 = FWP_V6_ADDR_AND_MASK {
                        addr: ip.octets(),
                        prefixLength: p.bits(),
                    };
                    (
                        FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        FWP_V6_ADDR_MASK,
                        Value {
                            v6AddrMask: &mut self.v6,
                        },
                    )
                }
            },
            DhcpV6Servers => {
                self.bytes.byteArray16 =
                    "ff02::1:2".parse::<std::net::Ipv6Addr>().unwrap().octets();
                (
                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    FWP_BYTE_ARRAY16_TYPE,
                    Value {
                        byteArray16: &mut self.bytes,
                    },
                )
            }
        };
        FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: comparison,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: kind,
                Anonymous: value,
            },
        }
    }
}

#[test]
#[ignore = "requires an elevated Windows process and the Base Filtering Engine"]
fn bfe_accepts_filters_without_commit() -> io::Result<()> {
    let policy = crate::platform::windows_plan::policy(
        &[
            "allexceptlan",
            "misconfigtun",
            "udp/10-20",
            "[2001:db8::/32]:icmp",
            "all",
        ]
        .map(String::from),
        &["0.0.0.0/0".parse().unwrap()],
        &[],
        &["192.0.2.1".parse().unwrap()],
        false,
        20348,
    )?;
    let engine = Engine::begin()?;
    let result = engine.add(super::ip::luid_by_index(1)?, &policy.filters);
    // SAFETY: abort this test's active transaction, never install live rules.
    check(unsafe { FwpmTransactionAbort0(engine.0 as HANDLE) })?;
    result
}
