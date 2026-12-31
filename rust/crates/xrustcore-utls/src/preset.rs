//! uTLS a13c59ffe98b, u_common.go and u_parrots.go. A profile describes the
//! advertised bytes, not a promise that a backend negotiates every algorithm.

use std::sync::OnceLock;

use crate::{Error, P256, Result, X25519, X25519_MLKEM768, index};
use ClientHelloSpec::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientHelloSpec {
    Chrome131,
    Chrome133,
    Chrome155,
    Firefox148,
    Safari26_3,
    Ios14,
    Android11OkHttp,
    Edge85,
    Browser360_7_5,
    Qq11_1,
}

const MODERN: [ClientHelloSpec; 5] = [Firefox148, Chrome131, Chrome133, Chrome155, Safari26_3];

/// Xray names, case insensitive. `""` is the default Chrome Auto. `random`
/// selects a single modern preset per process, as in Xray's `init`.
pub const SUPPORTED_FINGERPRINTS: &[&str] = &[
    "",
    "chrome",
    "yandex",
    "hellochrome_auto",
    "hellochrome_155",
    "hellochrome_131",
    "hellochrome_133",
    "firefox",
    "hellofirefox_auto",
    "hellofirefox_148",
    "safari",
    "hellosafari_auto",
    "hellosafari_26_3",
    "ios",
    "helloios_auto",
    "helloios_14",
    "android",
    "helloandroid_11_okhttp",
    "edge",
    "helloedge_auto",
    "helloedge_85",
    "360",
    "hello360_auto",
    "hello360_7_5",
    "qq",
    "helloqq_auto",
    "helloqq_11_1",
    "random",
];

impl ClientHelloSpec {
    pub fn from_fingerprint(name: &str) -> Result<Self> {
        if name.len() > 32 {
            return Err(Error::UnsupportedFingerprint);
        }
        Ok(match name.to_ascii_lowercase().as_str() {
            "" | "chrome" | "yandex" | "hellochrome_auto" | "hellochrome_155" => Chrome155,
            "hellochrome_131" => Chrome131,
            "hellochrome_133" => Chrome133,
            "firefox" | "hellofirefox_auto" | "hellofirefox_148" => Firefox148,
            "safari" | "hellosafari_auto" | "hellosafari_26_3" => Safari26_3,
            "ios" | "helloios_auto" | "helloios_14" => Ios14,
            "android" | "helloandroid_11_okhttp" => Android11OkHttp,
            "edge" | "helloedge_auto" | "helloedge_85" => Edge85,
            "360" | "hello360_auto" | "hello360_7_5" => Browser360_7_5,
            "qq" | "helloqq_auto" | "helloqq_11_1" => Qq11_1,
            "random" => {
                static CHOICE: OnceLock<ClientHelloSpec> = OnceLock::new();
                if let Some(choice) = CHOICE.get() {
                    return Ok(*choice);
                }
                let i = index(MODERN.len() as u8)?;
                *CHOICE.get_or_init(|| MODERN[usize::from(i)])
            }
            _ => return Err(Error::UnsupportedFingerprint),
        })
    }

    /// Xray's REALITY client can authenticate with either X25519 component.
    /// Current REALITY servers have a stricter admission policy.
    pub fn supports_reality(self) -> bool {
        let shares = self.key_share_groups();
        shares.contains(&X25519) || shares.contains(&X25519_MLKEM768)
    }

    /// Initial TLS 1.3 key shares, excluding GREASE. `supported_groups` also
    /// lists curves without a share, even for some TLS 1.2-only presets.
    pub(crate) fn key_share_groups(self) -> &'static [u16] {
        match self {
            Chrome131 | Chrome133 | Chrome155 | Safari26_3 => &[X25519_MLKEM768, X25519],
            Firefox148 => &[X25519_MLKEM768, X25519, P256],
            Ios14 | Edge85 | Qq11_1 => &[X25519],
            Android11OkHttp | Browser360_7_5 => &[],
        }
    }

    pub(crate) fn shuffled(self) -> bool {
        matches!(self, Chrome131 | Chrome133 | Chrome155)
    }

    pub(crate) fn ciphers(self) -> &'static [u16] {
        match self {
            Chrome131 | Chrome133 | Chrome155 | Edge85 | Qq11_1 => &[
                G, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ],
            Firefox148 => &[
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a,
                0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ],
            Safari26_3 => &[
                G, 0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a,
                0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
            ],
            Ios14 => &[
                G, 0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc024,
                0xc023, 0xc00a, 0xc009, 0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d,
                0x003c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
            ],
            Android11OkHttp => &[
                0xc02b, 0xc02c, 0xcca9, 0xc02f, 0xc030, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d,
                0x002f, 0x0035,
            ],
            Browser360_7_5 => &[
                0xc00a, 0xc014, 0x0039, 0x006b, 0x0035, 0x003d, 0xc007, 0xc009, 0xc023, 0xc011,
                0xc013, 0xc027, 0x0033, 0x0067, 0x0032, 0x0005, 0x0004, 0x002f, 0x003c, 0x000a,
            ],
        }
    }

    pub(crate) fn signatures(self) -> &'static [u16] {
        // Apple advertises rsa_pss_rsae_sha384 twice.
        match self {
            Chrome155 => &[
                G, 0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806,
                0x0601,
            ],
            Firefox148 => &[
                0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203,
                0x0201,
            ],
            Safari26_3 => &[
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
            ],
            Ios14 => &[
                0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601,
                0x0201,
            ],
            Android11OkHttp => &[
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
            ],
            Browser360_7_5 => &[
                0x0401, 0x0501, 0x0201, 0x0403, 0x0503, 0x0203, 0x0402, 0x0202,
            ],
            _ => &[
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
            ],
        }
    }

    pub(crate) fn groups(self) -> &'static [u16] {
        match self {
            Chrome131 | Chrome133 | Chrome155 => &[G, 4588, 29, 23, 24],
            Firefox148 => &[4588, 29, 23, 24, 25, 256, 257],
            Safari26_3 => &[G, 4588, 29, 23, 24, 25],
            Ios14 => &[G, 29, 23, 24, 25],
            Android11OkHttp => &[29, 23, 24],
            Browser360_7_5 => &[23, 24, 25],
            Edge85 | Qq11_1 => &[G, 29, 23, 24],
        }
    }

    pub(crate) fn extensions(self) -> &'static [u16] {
        match self {
            Chrome131 => &[
                G, 0, 23, RENEG, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, ALPS, ECH, G2,
            ],
            Chrome133 => &[
                G, 0, 23, RENEG, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, ALPS_NEW, ECH, G2,
            ],
            Chrome155 => &[
                G, 0, 23, RENEG, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, ALPS_NEW, ANCHORS, ECH,
                G2,
            ],
            Firefox148 => &[0, 23, RENEG, 10, 11, 16, 5, 34, 18, 51, 43, 13, 28, 27, ECH],
            Safari26_3 => &[G, 0, 23, RENEG, 10, 11, 16, 5, 13, 18, 51, 45, 43, 27, G2],
            Ios14 => &[G, 0, 23, RENEG, 10, 11, 16, 5, 13, 18, 51, 45, 43, G2, 21],
            Android11OkHttp => &[0, 23, RENEG, 10, 11, 5, 13],
            Edge85 => &[
                G, 0, 23, RENEG, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, G2, 21,
            ],
            Browser360_7_5 => &[0, RENEG, 10, 11, 35, 13172, 16, 30031, 5, 13],
            Qq11_1 => &[
                G, 0, 23, RENEG, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, ALPS, G2, 21,
            ],
        }
    }
}

pub(crate) const G: u16 = 0x0a0a;
pub(crate) const G2: u16 = 0x1a1a;
pub(crate) const RENEG: u16 = 0xff01;
pub(crate) const ECH: u16 = 0xfe0d;
pub const ALPS: u16 = 17513;
pub const ALPS_NEW: u16 = 17613;
pub(crate) const ANCHORS: u16 = 0xca34;
