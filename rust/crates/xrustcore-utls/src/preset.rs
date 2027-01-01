//! uTLS a13c59ffe98b, u_common.go and u_parrots.go. A profile describes the
//! advertised bytes, not a promise that a backend negotiates every algorithm.

use std::sync::OnceLock;

use crate::{Error, P256, Result, X25519, X25519_KYBER, X25519_MLKEM768, index};
mod randomized;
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
    Chrome58,
    Chrome70,
    Chrome72,
    Chrome100,
    Chrome106,
    Chrome115Pq,
    Chrome120,
    Chrome120Pq,
    Firefox55,
    Firefox63,
    Firefox99,
    Firefox102,
    Firefox105,
    Firefox120,
    Ios11,
    Ios12,
    Ios13,
    Safari16,
    Browser360_11,
    Randomized { seed: u64, alpn: bool, tls13: bool },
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
    "randomized",
    "randomizednoalpn",
    "hellorandomized",
    "hellorandomizedalpn",
    "hellorandomizednoalpn",
    "hellochrome_58",
    "hellochrome_62",
    "hellochrome_70",
    "hellochrome_72",
    "hellochrome_83",
    "hellochrome_87",
    "hellochrome_96",
    "hellochrome_100",
    "hellochrome_102",
    "hellochrome_106_shuffle",
    "hellochrome_115_pq",
    "hellochrome_120",
    "hellochrome_120_pq",
    "hellofirefox_55",
    "hellofirefox_56",
    "hellofirefox_63",
    "hellofirefox_65",
    "hellofirefox_99",
    "hellofirefox_102",
    "hellofirefox_105",
    "hellofirefox_120",
    "helloios_11_1",
    "helloios_12_1",
    "helloios_13",
    "helloedge_106",
    "hellosafari_16_0",
    "hello360_11_0",
];

/// Xray accepts the four PSK betas at Build time. Its UClient fails before
/// writing a cold ClientHello because the explicit PSK extension is empty.
pub fn known_fingerprint(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    SUPPORTED_FINGERPRINTS.contains(&name.as_str())
        || matches!(
            name.as_str(),
            "unsafe"
                | "hellogolang"
                | "hellochrome_100_psk"
                | "hellochrome_112_psk_shuf"
                | "hellochrome_114_padding_psk_shuf"
                | "hellochrome_115_pq_psk"
        )
}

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
            "hellochrome_58" | "hellochrome_62" => Chrome58,
            "hellochrome_70" => Chrome70,
            "hellochrome_72" => Chrome72,
            "hellochrome_83" | "hellochrome_87" => Edge85,
            "hellochrome_96" => Qq11_1,
            "hellochrome_100" | "hellochrome_102" | "helloedge_106" => Chrome100,
            "hellochrome_106_shuffle" => Chrome106,
            "hellochrome_115_pq" => Chrome115Pq,
            "hellochrome_120" => Chrome120,
            "hellochrome_120_pq" => Chrome120Pq,
            "hellofirefox_55" | "hellofirefox_56" => Firefox55,
            "hellofirefox_63" | "hellofirefox_65" => Firefox63,
            "hellofirefox_99" => Firefox99,
            "hellofirefox_102" => Firefox102,
            "hellofirefox_105" => Firefox105,
            "hellofirefox_120" => Firefox120,
            "helloios_11_1" => Ios11,
            "helloios_12_1" => Ios12,
            "helloios_13" => Ios13,
            "hellosafari_16_0" => Safari16,
            "hello360_11_0" => Browser360_11,
            n @ ("randomized"
            | "randomizednoalpn"
            | "hellorandomized"
            | "hellorandomizedalpn"
            | "hellorandomizednoalpn") => randomized::select(n)?,
            "random" => {
                static CHOICE: OnceLock<ClientHelloSpec> = OnceLock::new();
                if let Some(choice) = CHOICE.get() {
                    return Ok(*choice);
                }
                let i = index(MODERN.len() as u8)?;
                *CHOICE.get_or_init(|| MODERN[usize::from(i)])
            }
            n if known_fingerprint(n) => {
                return Err(if matches!(n, "unsafe" | "hellogolang") {
                    Error::UnsupportedFingerprint
                } else {
                    Error::Config("empty PSK in uTLS beta preset")
                });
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
    pub fn key_share_groups(self) -> &'static [u16] {
        match self {
            Chrome131 | Chrome133 | Chrome155 | Safari26_3 => &[X25519_MLKEM768, X25519],
            Firefox148 => &[X25519_MLKEM768, X25519, P256],
            Firefox63 | Firefox99 | Firefox102 | Firefox105 | Firefox120 => &[X25519, P256],
            Chrome115Pq | Chrome120Pq => &[X25519_KYBER, X25519],
            Android11OkHttp | Browser360_7_5 | Firefox55 | Chrome58 | Ios11 | Ios12 => &[],
            Randomized { seed, tls13, .. } => randomized::shares(seed, tls13),
            _ => &[X25519],
        }
    }

    pub(crate) fn shuffled(self) -> bool {
        matches!(
            self,
            Chrome131 | Chrome133 | Chrome155 | Chrome106 | Chrome115Pq | Chrome120 | Chrome120Pq
        )
    }

    pub fn firefox(self) -> bool {
        matches!(
            self,
            Firefox55 | Firefox63 | Firefox99 | Firefox102 | Firefox105 | Firefox120 | Firefox148
        )
    }

    pub fn safari(self) -> bool {
        matches!(self, Safari16 | Safari26_3)
    }

    pub fn protocols(self) -> &'static [&'static str] {
        match self {
            Android11OkHttp | Randomized { alpn: false, .. } => &[],
            Browser360_7_5 => &["spdy/2", "spdy/3", "spdy/3.1", "http/1.1"],
            Ios11 | Ios12 => &[
                "h2", "h2-16", "h2-15", "h2-14", "spdy/3.1", "spdy/3", "http/1.1",
            ],
            Firefox102 => &["h2"],
            _ => &["h2", "http/1.1"],
        }
    }

    pub(crate) fn versions(self) -> &'static [u16] {
        match self {
            Firefox63 | Firefox99 | Ios13 => &[772, 771, 770, 769],
            Randomized { seed, .. } if seed & 4 != 0 => &[772, 771, 770, 769],
            Firefox102 | Firefox105 | Firefox120 | Firefox148 | Randomized { .. } => &[772, 771],
            Ios14 | Edge85 | Qq11_1 | Safari16 | Browser360_11 | Chrome70 | Chrome72 => {
                &[G, 772, 771, 770, 769]
            }
            _ => &[G, 772, 771],
        }
    }

    pub(crate) fn ciphers(self) -> Vec<u16> {
        let list: &[u16] = match self {
            Randomized { seed, tls13, .. } => return randomized::ciphers(seed, tls13),
            Chrome58 => &[
                G, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x9c, 0x9d,
                0x2f, 0x35, 10,
            ],
            Chrome70 | Chrome72 | Browser360_11 => return [Chrome131.ciphers(), vec![10]].concat(),
            Chrome100 | Chrome106 | Chrome115Pq | Chrome120 | Chrome120Pq => {
                return Chrome131.ciphers();
            }
            Firefox55 => return Firefox63.ciphers()[3..].to_vec(),
            Firefox63 => &[
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a,
                0xc009, 0xc013, 0xc014, 0x33, 0x39, 0x2f, 0x35, 10,
            ],
            Firefox99 => return [Firefox148.ciphers(), vec![10]].concat(),
            Firefox102 | Firefox105 | Firefox120 => return Firefox148.ciphers(),
            Ios11 => return Ios13.ciphers()[3..23].to_vec(),
            Ios12 => return Ios13.ciphers()[3..].to_vec(),
            Ios13 => &[
                0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xc024, 0xc023, 0xc00a, 0xc009, 0xcca9,
                0xc030, 0xc02f, 0xc028, 0xc027, 0xc014, 0xc013, 0xcca8, 0x9d, 0x9c, 0x3d, 0x3c,
                0x35, 0x2f, 0xc008, 0xc012, 10,
            ],
            Safari16 => {
                let mut v = Safari26_3.ciphers();
                v[1..4].rotate_right(1);
                return v;
            }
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
        };
        list.to_vec()
    }

    pub(crate) fn signatures(self) -> Vec<u16> {
        // Apple advertises rsa_pss_rsae_sha384 twice.
        let list: &[u16] = match self {
            Randomized { seed, tls13, .. } => return randomized::signatures(seed, tls13),
            Chrome155 => &[
                G, 0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806,
                0x0601,
            ],
            Firefox148 | Firefox55 | Firefox63 | Firefox99 | Firefox102 | Firefox105
            | Firefox120 => &[
                0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203,
                0x0201,
            ],
            Safari26_3 => &[
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
            ],
            Ios14 | Ios13 | Ios12 | Safari16 => &[
                0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601,
                0x0201,
            ],
            Android11OkHttp | Chrome58 | Chrome70 | Chrome72 | Browser360_11 | Ios11 => &[
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
            ],
            Browser360_7_5 => &[
                0x0401, 0x0501, 0x0201, 0x0403, 0x0503, 0x0203, 0x0402, 0x0202,
            ],
            _ => &[
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
            ],
        };
        list.to_vec()
    }

    pub fn groups(self) -> Vec<u16> {
        let list: &[u16] = match self {
            Randomized { seed, tls13, .. } => return randomized::groups(seed, tls13),
            Chrome115Pq | Chrome120Pq => &[G, X25519_KYBER, 29, 23, 24],
            Firefox55 | Ios11 | Ios12 | Ios13 => &[29, 23, 24, 25],
            Firefox63 | Firefox99 | Firefox102 | Firefox105 | Firefox120 => {
                &[29, 23, 24, 25, 256, 257]
            }
            Chrome131 | Chrome133 | Chrome155 => &[G, 4588, 29, 23, 24],
            Firefox148 => &[4588, 29, 23, 24, 25, 256, 257],
            Safari26_3 => &[G, 4588, 29, 23, 24, 25],
            Ios14 | Safari16 => &[G, 29, 23, 24, 25],
            Android11OkHttp => &[29, 23, 24],
            Browser360_7_5 => &[23, 24, 25],
            _ => &[G, 29, 23, 24],
        };
        list.to_vec()
    }

    pub(crate) fn extensions(self) -> Vec<u16> {
        let list: &[u16] = match self {
            Randomized { seed, alpn, tls13 } => return randomized::extensions(seed, alpn, tls13),
            Chrome58 => &[G, RENEG, 0, 23, 35, 13, 5, 18, 16, 30032, 11, 10, G2, 21],
            Chrome70 => &[
                G, RENEG, 0, 23, 35, 13, 5, 18, 16, 30032, 11, 51, 45, 43, 10, 27, G2, 21,
            ],
            Browser360_11 => &[
                G, 0, 23, RENEG, 10, 11, 35, 16, 5, 13, 18, 30032, 51, 45, 43, 27, G2, 21,
            ],
            Firefox55 => &[0, 23, RENEG, 10, 11, 35, 16, 5, 13, 21],
            Firefox63 => &[0, 23, RENEG, 10, 11, 35, 16, 5, 51, 43, 13, 45, 28, 21],
            Firefox99 | Firefox102 | Firefox105 => {
                &[0, 23, RENEG, 10, 11, 35, 16, 5, 34, 51, 43, 13, 45, 28, 21]
            }
            Firefox120 => &[
                0, 23, RENEG, 10, 11, 35, 16, 5, 34, 51, 43, 13, 45, 28, ECH, 21,
            ],
            Ios11 | Ios12 => &[RENEG, 0, 23, 13, 5, 13172, 18, 16, 11, 10],
            Ios13 => &[RENEG, 0, 23, 13, 5, 18, 16, 11, 51, 45, 43, 10, 21],
            Safari16 => &[
                G, 0, 23, RENEG, 10, 11, 16, 5, 13, 18, 51, 45, 43, 27, G2, 21,
            ],
            Chrome120 | Chrome120Pq => return Chrome131.extensions(),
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
            Edge85 | Chrome72 => &[
                G, 0, 23, RENEG, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, G2, 21,
            ],
            Browser360_7_5 => &[0, RENEG, 10, 11, 35, 13172, 16, 30031, 5, 13],
            Qq11_1 | Chrome100 | Chrome106 | Chrome115Pq => &[
                G, 0, 23, RENEG, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, ALPS, G2, 21,
            ],
        };
        list.to_vec()
    }
}

pub(crate) const G: u16 = 0x0a0a;
pub(crate) const G2: u16 = 0x1a1a;
pub(crate) const RENEG: u16 = 0xff01;
pub(crate) const ECH: u16 = 0xfe0d;
pub const ALPS: u16 = 17513;
pub const ALPS_NEW: u16 = 17613;
pub(crate) const ANCHORS: u16 = 0xca34;
