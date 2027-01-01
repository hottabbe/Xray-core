use std::net::IpAddr;

use x25519_dalek::{PublicKey, StaticSecret};

use crate::{
    ClientKeys, Error, MAX_HELLO_LEN, Result, agent_len, index,
    preset::{ALPS, ALPS_NEW, ANCHORS, ClientHelloSpec, ECH, G, G2, RENEG},
    random,
};
use ClientHelloSpec::*;

/// Outer GREASE ECH, not an encrypted inner ClientHello. The low two bits
/// select a Chrome payload size; Firefox uses bit 0 to choose the AEAD.
pub struct EchGrease {
    pub config_id: u8,
    pub choice: u8,
    pub encapsulated_key: [u8; 32],
    pub payload: [u8; 240],
}

impl EchGrease {
    fn generate() -> Result<Self> {
        let [config_id, choice] = random()?;
        // The HPKE sender's `enc` for DHKEM(X25519) is an ephemeral public key.
        let key = StaticSecret::from(random::<32>()?);
        Ok(Self {
            config_id,
            choice,
            encapsulated_key: PublicKey::from(&key).to_bytes(),
            payload: random()?,
        })
    }

    fn write(&self, out: &mut Vec<u8>, spec: ClientHelloSpec) {
        let (aead, len) = if spec.firefox() {
            (1 + 2 * (self.choice & 1), 239)
        } else {
            (1, 144 + 32 * (self.choice & 3))
        };
        out.extend([0, 0, 1, 0, aead, self.config_id, 0, 32]);
        out.extend(self.encapsulated_key);
        out.extend([0, len]);
        out.extend_from_slice(&self.payload[..usize::from(len)]);
    }
}

/// All per-connection inputs, including the independent sources of randomness
/// in uTLS. Use `new` for fresh material. Fixed fields are for tests only.
pub struct ClientHelloParams<'a> {
    pub server_name: &'a str,
    /// None selects the preset, Some(&[]) suppresses ALPN.
    pub alpn: Option<&'a [&'a str]>,
    /// Xray WebsocketHandshakeContext: only explicit h2,http/1.1 preserves h2.
    pub websocket: bool,
    pub random: [u8; 32],
    pub session_id: [u8; 32],
    pub keys: ClientKeys,
    /// Eight little-endian uTLS seed slots.
    pub grease_seed: [u8; 16],
    pub ech: EchGrease,
    /// Fisher-Yates swap partner for each index, processed in reverse.
    /// All zeros preserve Chrome's original order (slot zero is pinned).
    pub shuffle: [u8; 19],
}

impl<'a> ClientHelloParams<'a> {
    pub fn new(spec: ClientHelloSpec, server_name: &'a str) -> Result<Self> {
        Ok(Self {
            server_name,
            alpn: None,
            websocket: false,
            random: random()?,
            session_id: random()?,
            keys: ClientKeys::generate(spec)?,
            grease_seed: random()?,
            ech: EchGrease::generate()?,
            shuffle: permutation(spec)?,
        })
    }

    fn protocols(&self, spec: ClientHelloSpec) -> &[&str] {
        const DEFAULT: &[&str] = &["h2", "http/1.1"];
        if self.websocket && self.alpn != Some(DEFAULT) {
            return &["http/1.1"];
        }
        self.alpn.unwrap_or(spec.protocols())
    }
}

fn permutation(spec: ClientHelloSpec) -> Result<[u8; 19]> {
    let mut shuffle = [0; 19];
    if spec.shuffled() {
        for (i, slot) in shuffle.iter_mut().enumerate().skip(1) {
            *slot = index((i + 1) as u8)?;
        }
    }
    Ok(shuffle)
}

fn grease(seed: &[u8; 16]) -> [u16; 8] {
    let mut slots = std::array::from_fn(|i| u16::from_be_bytes([(seed[2 * i] & 0xf0) | 10; 2]));
    if slots[2] == slots[3] {
        slots[3] ^= 0x1010;
    }
    slots
}

pub(crate) fn sni(name: &str) -> Result<&str> {
    if name.len() > 254 || !name.is_ascii() || name.bytes().any(|b| b.is_ascii_control()) {
        return Err(Error::Config("invalid SNI"));
    }
    let unbracketed = name
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(name);
    let host = unbracketed
        .split_once('%')
        .map_or(unbracketed, |(ip, _)| ip);
    if host.parse::<IpAddr>().is_ok() {
        return Ok("");
    }
    let name = name.trim_end_matches('.');
    if name.len() > 253 {
        return Err(Error::Config("invalid SNI"));
    }
    Ok(name)
}

fn order(spec: ClientHelloSpec, swaps: &[u8; 19]) -> Result<Vec<u16>> {
    let mut codes = spec.extensions();
    if spec.shuffled() {
        // uTLS shuffles *all* slots and skips the swap if either position is
        // invariant. Shuffling only the middle would change the distribution.
        for i in (1..codes.len()).rev() {
            let j = usize::from(swaps[i]);
            if j > i {
                return Err(Error::Config("invalid extension permutation"));
            }
            if !matches!(codes[i], G | G2 | 21 | 41) && !matches!(codes[j], G | G2 | 21 | 41) {
                codes.swap(i, j);
            }
        }
    }
    Ok(codes)
}

// Finish a uint16-length-prefixed TLS vector started at `at`.
fn finish(out: &mut [u8], at: usize) -> Result<()> {
    let len = u16::try_from(out.len() - at - 2).map_err(|_| Error::TooLarge)?;
    out[at..at + 2].copy_from_slice(&len.to_be_bytes());
    Ok(())
}

fn list(out: &mut Vec<u8>, items: &[u16], grease: u16) {
    // Only the small, static preset tables use this helper.
    out.extend(((items.len() * 2) as u16).to_be_bytes());
    for &v in items {
        out.extend(if v == G { grease } else { v }.to_be_bytes());
    }
}

fn write_alpn(out: &mut Vec<u8>, protocols: &[&str]) -> Result<()> {
    let start = out.len();
    out.extend([0, 0]);
    for protocol in protocols {
        if protocol.is_empty() || protocol.len() > 255 {
            return Err(Error::Config("invalid ALPN protocol length"));
        }
        if out.len() + 1 + protocol.len() > MAX_HELLO_LEN {
            return Err(Error::TooLarge);
        }
        out.push(protocol.len() as u8);
        out.extend_from_slice(protocol.as_bytes());
    }
    finish(out, start)
}

/// Chrome's QUIC preset shares these two extension bodies with Chrome 155
/// over TCP, but uses different ciphers, key shares and extensions.
pub fn chrome_quic_extensions() -> Result<(Vec<u8>, Vec<u8>)> {
    let mut anchors = Vec::new();
    trust_anchors(&mut anchors)?;
    let mut grease = Vec::new();
    EchGrease::generate()?.write(&mut grease, Chrome155);
    Ok((anchors, grease))
}

fn trust_anchors(out: &mut Vec<u8>) -> Result<()> {
    // Chrome 155 root-store IDs (u_chrome155.go), grouped by common prefix.
    let start = out.len();
    out.extend([0, 0]);
    for id in [1, 6, 13, 14, 15, 18, 19, 20] {
        out.extend([5, 0x82, 0xdf, 0x13, 2, id]);
    }
    for id in [7, 8, 9, 10, 11, 12, 13, 18, 19] {
        out.extend([8, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 1, id]);
    }
    for id in [1, 4, 5, 6, 7, 8, 10, 11, 12, 13, 15] {
        out.extend([4, 0xd6, 0x79, 9, id]);
    }
    finish(out, start)
}

fn supplement(spec: ClientHelloSpec, code: u16, ech: &EchGrease, out: &mut Vec<u8>) -> Result<()> {
    match code {
        G | 18 | 23 | 13172 | 30031 | 30032 => {}
        G2 | RENEG => out.push(0),
        27 if spec == Firefox148 => out.extend([6, 0, 1, 0, 2, 0, 3]),
        27 => out.extend([2, 0, if spec.safari() { 1 } else { 2 }]),
        28 => out.extend([0x40, 1]),
        34 => list(out, &[0x0403, 0x0503, 0x0603, 0x0203], 0),
        ALPS | ALPS_NEW => out.extend([0, 3, 2, b'h', b'2']),
        ANCHORS => trust_anchors(out)?,
        ECH => ech.write(out, spec),
        _ => return Err(Error::Config("unknown preset extension")),
    }
    Ok(())
}

/// Per-dial public offer for a backend that owns the actual keys, SNI,
/// ALPN, resumption state, retry and transcript. Empty bodies for these
/// dynamic fields are ordering slots, not pre-serialized extensions.
pub struct ClientHelloLayout {
    pub ciphers: Vec<u16>,
    pub groups: Vec<u16>,
    pub signatures: Vec<u16>,
    pub versions: Vec<u16>,
    pub extensions: Vec<(u16, Vec<u8>)>,
}

impl ClientHelloSpec {
    pub fn layout(self, http11: bool) -> Result<ClientHelloLayout> {
        let [cipher, group, first, last, version, _, _, signature] = grease(&random()?);
        let replace = |mut items: Vec<u16>, value| {
            for item in &mut items {
                if *item == G {
                    *item = value;
                }
            }
            items
        };
        let ech = EchGrease::generate()?;
        let mut extensions = Vec::new();
        for code in order(self, &permutation(self)?)? {
            let mut data = Vec::new();
            let id = match code {
                ALPS_NEW if http11 => continue,
                G => first,
                G2 => last,
                _ => code,
            };
            if !matches!(code, 0 | 5 | 10 | 11 | 13 | 16 | 21 | 35 | 43 | 45 | 51) {
                supplement(self, code, &ech, &mut data)?;
            }
            extensions.push((id, data));
        }
        Ok(ClientHelloLayout {
            ciphers: replace(self.ciphers(), cipher),
            groups: replace(self.groups(), group),
            signatures: replace(self.signatures(), signature),
            versions: replace(self.versions().to_vec(), version),
            extensions,
        })
    }
}

/// Serialize the handshake, including type and uint24 length but no record
/// header. For REALITY use [`crate::reality::RealityClientConfig::seal`].
pub fn build_client_hello(
    spec: ClientHelloSpec,
    params: &ClientHelloParams<'_>,
) -> Result<Vec<u8>> {
    build_with_ticket(spec, params, &[])
}

/// Populate the preset's existing RFC 5077 extension, before signing or
/// hashing the handshake. Do not append a TLS 1.3 PSK to a browser preset.
pub fn build_with_ticket(
    spec: ClientHelloSpec,
    params: &ClientHelloParams<'_>,
    ticket: &[u8],
) -> Result<Vec<u8>> {
    if Some(spec) != params.keys.spec {
        return Err(Error::Config("key material for a different preset"));
    }
    if ticket.len() > MAX_HELLO_LEN || (!ticket.is_empty() && !spec.extensions().contains(&35)) {
        return Err(Error::Config("invalid session ticket for preset"));
    }
    let name = sni(params.server_name)?;
    let alpn = params.protocols(spec);
    let [cipher, group, first, last, version, _, _, signature] = grease(&params.grease_seed);
    let mut codes = order(spec, &params.shuffle)?;
    if !alpn.is_empty() && !codes.contains(&16) {
        codes.push(16);
    }
    let mut out = Vec::with_capacity(2048);
    out.extend([1, 0, 0, 0, 3, 3]);
    out.extend(params.random);
    out.push(32);
    out.extend(params.session_id);
    list(&mut out, &spec.ciphers(), cipher);
    out.extend([1, 0]); // compression: null
    let extensions = out.len();
    out.extend([0, 0]);
    let mut padding = None;
    for code in codes {
        let id = match code {
            G => first,
            G2 => last,
            0 if name.is_empty() => continue,
            16 if alpn.is_empty() => continue,
            ALPS_NEW if params.websocket && alpn == ["http/1.1"] => continue,
            21 => {
                // Randomized profiles can put padding before other fields.
                // BoringPaddingStyle measures the entire unpadded message.
                padding = Some(out.len());
                continue;
            }
            _ => code,
        };
        out.extend(id.to_be_bytes());
        let len = out.len();
        out.extend([0, 0]);
        match code {
            35 => out.extend_from_slice(ticket),
            0 => {
                out.extend(((name.len() + 3) as u16).to_be_bytes());
                out.push(0);
                out.extend((name.len() as u16).to_be_bytes());
                out.extend_from_slice(name.as_bytes());
            }
            5 => out.extend([1, 0, 0, 0, 0]),
            10 => list(&mut out, &spec.groups(), group),
            11 => out.extend([1, 0]),
            13 => list(&mut out, &spec.signatures(), signature),
            16 => write_alpn(&mut out, alpn)?,
            43 => {
                let versions = spec.versions();
                out.push((versions.len() * 2) as u8);
                for v in versions {
                    out.extend(if *v == G { version } else { *v }.to_be_bytes());
                }
            }
            45 => out.extend([1, 1]),
            51 => {
                let start = out.len();
                out.extend([0, 0]);
                if spec.groups().contains(&G) {
                    out.extend(group.to_be_bytes());
                    out.extend([0, 1, 0]);
                }
                params.keys.write_offers(&mut out);
                finish(&mut out, start)?;
            }
            _ => supplement(spec, code, &params.ech, &mut out)?,
        }
        finish(&mut out, len)?;
    }
    if let Some(at) = padding
        && (256..512).contains(&out.len())
    {
        let len = 508usize.saturating_sub(out.len()).max(1);
        out.splice(
            at..at,
            [0, 21, 0, len as u8]
                .into_iter()
                .chain(std::iter::repeat_n(0, len)),
        );
    }
    if out.len() > MAX_HELLO_LEN {
        return Err(Error::TooLarge);
    }
    finish(&mut out, extensions)?;
    finish(&mut out, 2)?; // high byte of uint24 is zero under MAX_HELLO_LEN
    Ok(out)
}

/// Frame an initial ClientHello with uTLS's legacy record version 0x0301.
pub fn record(handshake: &[u8]) -> Result<Vec<u8>> {
    if handshake.first() != Some(&1) || agent_len(handshake)? != handshake.len() {
        return Err(Error::Hello("expected one handshake"));
    }
    let mut out = Vec::with_capacity(handshake.len() + 5);
    out.extend([22, 3, 1]);
    out.extend((handshake.len() as u16).to_be_bytes());
    out.extend_from_slice(handshake);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grease_slots_and_collision() {
        let mut seed = [0u8; 16];
        for n in 0..=255 {
            seed[4] = n;
            seed[6] = n;
            seed[5] = !n;
            let slots = grease(&seed);
            assert_eq!(slots[2], u16::from_be_bytes([(n & 0xf0) | 10; 2]));
            assert_eq!(slots[2] ^ slots[3], 0x1010);
        }
    }
}
