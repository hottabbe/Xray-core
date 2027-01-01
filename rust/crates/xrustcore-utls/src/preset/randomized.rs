//! u_parrots.go generateRandomizedSpec weights. Only public layout decisions
//! use this PRNG; key shares, TLS random and session IDs use OS entropy.
use super::{ALPS, ClientHelloSpec, RENEG};
use crate::{Result, random};
use fastrand::Rng;
use std::sync::OnceLock;

pub(super) fn select(name: &str) -> Result<ClientHelloSpec> {
    static ALPN: OnceLock<u64> = OnceLock::new();
    static NO_ALPN: OnceLock<u64> = OnceLock::new();
    let process_seed = match name {
        "randomized" => Some(&ALPN),
        "randomizednoalpn" => Some(&NO_ALPN),
        _ => None,
    };
    let seed = if let Some(value) = process_seed.and_then(OnceLock::get) {
        *value
    } else {
        let fresh = u64::from_le_bytes(random()?);
        process_seed.map_or(fresh, |slot| *slot.get_or_init(|| fresh))
    };
    let mut rng = Rng::with_seed(seed);
    let alpn = if name == "hellorandomized" {
        rng.u8(0..100) < 70
    } else {
        !name.ends_with("noalpn")
    };
    let tls13 = process_seed.is_some() || rng.u8(0..100) < 40;
    Ok(ClientHelloSpec::Randomized { seed, alpn, tls13 })
}

pub(super) fn shares(seed: u64, tls13: bool) -> &'static [u16] {
    if !tls13 {
        return &[];
    }
    match seed & 3 {
        0 => &[29],
        1 => &[29, 23],
        2 => &[4588, 29],
        _ => &[4588, 29, 23],
    }
}

pub(super) fn groups(seed: u64, tls13: bool) -> Vec<u16> {
    let mut r = Rng::with_seed(seed ^ 1);
    let mut groups = Vec::new();
    // Keep shares a subset of supported_groups even when the independent
    // uTLS coins would omit a group that has a share.
    if tls13 && (shares(seed, tls13).contains(&4588) || r.u8(0..100) < 42) {
        groups.push(4588);
    }
    if tls13 || r.u8(0..100) < 71 {
        groups.push(29);
    }
    groups.extend([23, 24]);
    if r.u8(0..100) < 46 {
        groups.push(25);
    }
    groups
}

pub(super) fn extensions(seed: u64, alpn: bool, tls13: bool) -> Vec<u16> {
    let mut r = Rng::with_seed(seed ^ 2);
    let mut codes = vec![0, 35, 13, 11, 10];
    if alpn {
        codes.push(16);
    }
    if tls13 || r.u8(0..100) < 62 {
        codes.push(21);
    }
    for (code, weight) in [(5, 74), (18, 46), (RENEG, 75), (23, 77)] {
        if r.u8(0..100) < weight {
            codes.push(code);
        }
    }
    if tls13 {
        codes.extend([51, 45, 43]);
        if alpn && r.u8(0..100) < 33 {
            codes.push(ALPS);
        }
    }
    r.shuffle(&mut codes);
    codes
}

pub(super) fn signatures(seed: u64, tls13: bool) -> Vec<u16> {
    let mut r = Rng::with_seed(seed ^ 3);
    let mut ids = vec![0x403, 0x401, 0x503, 0x501, 0x201, 0x601];
    if r.u8(0..100) < 63 {
        ids.push(0x203);
    }
    if r.u8(0..100) < 59 {
        ids.push(0x603);
    }
    if tls13 || r.u8(0..100) < 51 {
        ids.push(0x804);
        if r.u8(0..100) < 90 {
            ids.extend([0x805, 0x806]);
        }
    }
    r.shuffle(&mut ids);
    ids
}

pub(super) fn ciphers(seed: u64, tls13: bool) -> Vec<u16> {
    let mut r = Rng::with_seed(seed ^ 4);
    let mut ids = Vec::new();
    if tls13 {
        ids.extend([0x1301, 0x1302, 0x1303]);
        r.shuffle(&mut ids);
    }
    let mut modern = [
        0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc023, 0xc027, 0x9c, 0x9d, 0x3c,
    ];
    let mut old = vec![0xc009, 0xc00a, 0xc013, 0xc014, 0xc012, 10, 0x2f, 0x35];
    if !tls13 {
        old.extend([0xc007, 0xc011, 5]);
    }
    r.shuffle(&mut modern);
    r.shuffle(&mut old);
    ids.extend(modern);
    ids.extend(old);
    let len = ids.len();
    let mut i = 0;
    ids.retain(|_| {
        let keep = r.usize(0..100 * len) >= 40 * i;
        i += 1;
        keep
    });
    ids
}
