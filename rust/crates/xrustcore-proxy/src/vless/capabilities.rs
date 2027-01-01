//! XRustCore v1 capability marker in VLESS Addons. This codec does not decide
//! whether a transport or session is eligible to send or apply a marker.

use super::encoding::MAX_ADDONS_LEN;

pub const XRC_FIELD_NUMBER: u32 = 50001;
pub const XRC_MAGIC: [u8; 4] = *b"XRC!";
pub const XRC_VERSION: u8 = 1;

const XRC_KEY: [u8; 3] = [0x8a, 0xb5, 0x18];
const PREFIX_LEN: usize = 22;
const MAX_ENVELOPE_LEN: usize = 64;
const MAX_TLVS: usize = 8;
const MAX_TLV_VALUE_LEN: usize = 40;
// Match prost's default recursion limit for skipping unknown fields.
const MAX_GROUP_DEPTH: usize = 100;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Capabilities(u32);

impl Capabilities {
    pub const MUX_LIMIT: Self = Self(1 << 0);
    pub const XUDP_LIMIT: Self = Self(1 << 1);
    pub const IDLE_HINT_S: Self = Self(1 << 2);
    pub const TX_DEBT_KIB: Self = Self(1 << 3);
    pub const KNOWN: Self = Self(0x0f);

    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Kind {
    Offer = 1,
    Accept = 2,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Params {
    pub mux_limit: Option<u16>,
    pub xudp_limit: Option<u16>,
    pub idle_hint_s: Option<u16>,
    pub tx_debt_kib: Option<u16>,
}

impl Params {
    fn slots(&self) -> [Option<u16>; 4] {
        [
            self.mux_limit,
            self.xudp_limit,
            self.idle_hint_s,
            self.tx_debt_kib,
        ]
    }

    fn caps(&self) -> Capabilities {
        let mut bits = 0;
        for (index, value) in self.slots().into_iter().enumerate() {
            if value.is_some() {
                bits |= 1 << index;
            }
        }
        Capabilities(bits)
    }

    fn validate(&self, caps: Capabilities, kind: Kind) -> Result<(), CapabilitiesError> {
        let known_bits = caps.0 & Capabilities::KNOWN.0;
        if known_bits != self.caps().0 || (kind == Kind::Accept && known_bits != caps.0) {
            return Err(CapabilitiesError::Caps);
        }
        if caps.0 != 0 && !caps.contains(Capabilities::MUX_LIMIT) {
            return Err(CapabilitiesError::MissingMuxLimit);
        }
        if self.slots().contains(&Some(0))
            || self.xudp_limit > self.mux_limit
            || self
                .tx_debt_kib
                .is_some_and(|value| !(16..=1024).contains(&value) || !value.is_power_of_two())
        {
            return Err(CapabilitiesError::Parameter);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Envelope {
    pub kind: Kind,
    pub caps: Capabilities,
    pub offer_id: [u8; 12],
    pub params: Params,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CapabilitiesError {
    #[error("XRustCore envelope length must be between 22 and 64 bytes")]
    Length,
    #[error("unrecognized XRustCore magic")]
    Magic,
    #[error("unsupported XRustCore major version")]
    Version,
    #[error("unexpected XRustCore marker kind")]
    Kind,
    #[error("XRustCore offer ID must be nonzero")]
    ZeroOfferId,
    #[error("invalid XRustCore TLV layout")]
    Tlv,
    #[error("XRustCore capabilities and parameters do not match")]
    Caps,
    #[error("XRustCore MUX_LIMIT is required")]
    MissingMuxLimit,
    #[error("XRustCore parameter value is out of range")]
    Parameter,
    #[error("could not generate XRustCore offer ID: {0}")]
    Random(#[from] getrandom::Error),
}

impl Envelope {
    /// Encodes the envelope alone, without the protobuf tag and length.
    pub fn encode(&self) -> Result<Vec<u8>, CapabilitiesError> {
        self.validate()?;
        let mut bytes = Vec::with_capacity(self.encoded_len());
        self.write_to(&mut bytes);
        Ok(bytes)
    }

    fn encoded_len(&self) -> usize {
        PREFIX_LEN + 4 * (self.caps.0 & Capabilities::KNOWN.0).count_ones() as usize
    }

    fn write_to(&self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(&XRC_MAGIC);
        bytes.extend_from_slice(&[XRC_VERSION, self.kind as u8]);
        bytes.extend_from_slice(&self.caps.bits().to_be_bytes());
        bytes.extend_from_slice(&self.offer_id);
        for (index, value) in self.params.slots().into_iter().enumerate() {
            if let Some(value) = value {
                bytes.extend_from_slice(&[(index + 1) as u8, 2]);
                bytes.extend_from_slice(&value.to_be_bytes());
            }
        }
    }

    /// Decodes the envelope alone. Unknown OFFER bits and unknown TLVs are
    /// discarded. An empty mask is syntactically valid but cannot negotiate.
    pub fn decode(bytes: &[u8]) -> Result<Self, CapabilitiesError> {
        if !(PREFIX_LEN..=MAX_ENVELOPE_LEN).contains(&bytes.len()) {
            return Err(CapabilitiesError::Length);
        }
        if bytes[..4] != XRC_MAGIC {
            return Err(CapabilitiesError::Magic);
        }
        if bytes[4] != XRC_VERSION {
            return Err(CapabilitiesError::Version);
        }
        let kind = match bytes[5] {
            1 => Kind::Offer,
            2 => Kind::Accept,
            _ => return Err(CapabilitiesError::Kind),
        };
        let caps = Capabilities(u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]));
        let mut offer_id = [0; 12];
        offer_id.copy_from_slice(&bytes[10..PREFIX_LEN]);
        let mut rest = &bytes[PREFIX_LEN..];
        let mut previous = 0;
        let mut values = [None; 4];
        for _ in 0..MAX_TLVS {
            if rest.is_empty() {
                break;
            }
            let (&[ty, len], tail) = rest
                .split_first_chunk::<2>()
                .ok_or(CapabilitiesError::Tlv)?;
            let len = usize::from(len);
            if ty <= previous || !(1..=MAX_TLV_VALUE_LEN).contains(&len) {
                return Err(CapabilitiesError::Tlv);
            }
            let (value, tail) = tail.split_at_checked(len).ok_or(CapabilitiesError::Tlv)?;
            if let Some(slot) = values.get_mut(usize::from(ty - 1)) {
                let [high, low] = value else {
                    return Err(CapabilitiesError::Tlv);
                };
                *slot = Some(u16::from_be_bytes([*high, *low]));
            }
            previous = ty;
            rest = tail;
        }
        if !rest.is_empty() {
            return Err(CapabilitiesError::Tlv);
        }
        let [mux_limit, xudp_limit, idle_hint_s, tx_debt_kib] = values;
        let mut envelope = Self {
            kind,
            caps,
            offer_id,
            params: Params {
                mux_limit,
                xudp_limit,
                idle_hint_s,
                tx_debt_kib,
            },
        };
        envelope.validate()?;
        envelope.caps.0 &= Capabilities::KNOWN.0;
        Ok(envelope)
    }

    /// Applies an ACCEPT only if it matches the original OFFER and each
    /// accepted parameter is at most the value offered.
    pub fn accepted_for(&self, offer: &Offer) -> Option<Accepted> {
        self.validate_marker(Kind::Accept).ok()?;
        if self.offer_id != offer.0.offer_id || !offer.0.caps.contains(self.caps) {
            return None;
        }
        for (accepted, offered) in self.params.slots().into_iter().zip(offer.0.params.slots()) {
            if accepted > offered {
                return None;
            }
        }
        Some(Accepted {
            caps: self.caps,
            params: self.params,
        })
    }

    fn validate(&self) -> Result<(), CapabilitiesError> {
        if self.offer_id == [0; 12] {
            return Err(CapabilitiesError::ZeroOfferId);
        }
        self.params.validate(self.caps, self.kind)
    }

    fn validate_marker(&self, expected: Kind) -> Result<(), CapabilitiesError> {
        if self.kind != expected {
            return Err(CapabilitiesError::Kind);
        }
        if !self.caps.contains(Capabilities::MUX_LIMIT) {
            return Err(CapabilitiesError::MissingMuxLimit);
        }
        self.validate()
    }

    pub(super) fn encode_field(&self, expected: Kind) -> Result<Vec<u8>, CapabilitiesError> {
        self.validate_marker(expected)?;
        let len = self.encoded_len();
        let mut field = Vec::with_capacity(4 + len);
        field.extend_from_slice(&XRC_KEY);
        field.push(len as u8); // This encoder writes at most four known TLVs.
        self.write_to(&mut field);
        Ok(field)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Offer(Envelope);

impl Offer {
    /// Generates a fresh OFFER. A zero limit returns a custom `getrandom`
    /// error; use [`Self::from_params`] for typed parameter errors.
    pub fn new_mux_limit(limit: u16) -> Result<Self, getrandom::Error> {
        if limit == 0 {
            return Err(getrandom::Error::new_custom(0));
        }
        Ok(Self(Envelope {
            kind: Kind::Offer,
            caps: Capabilities::MUX_LIMIT,
            offer_id: random_offer_id()?,
            params: Params {
                mux_limit: Some(limit),
                ..Params::default()
            },
        }))
    }

    /// Validates the parameters and generates a new correlation ID.
    pub fn from_params(params: Params) -> Result<Self, CapabilitiesError> {
        let caps = params.caps();
        if !caps.contains(Capabilities::MUX_LIMIT) {
            return Err(CapabilitiesError::MissingMuxLimit);
        }
        params.validate(caps, Kind::Offer)?;
        Ok(Self(Envelope {
            kind: Kind::Offer,
            caps,
            offer_id: random_offer_id()?,
            params,
        }))
    }

    pub fn as_envelope(&self) -> &Envelope {
        &self.0
    }

    pub fn encode(&self) -> Result<Vec<u8>, CapabilitiesError> {
        self.0.encode()
    }
}

fn random_offer_id() -> Result<[u8; 12], getrandom::Error> {
    loop {
        let mut id = [0; 12];
        getrandom::fill(&mut id)?;
        if id != [0; 12] {
            return Ok(id);
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Accept(Envelope);

impl Accept {
    /// Selects MUX_LIMIT, clamped to the server's local ceiling.
    pub fn for_offer(offer: &Offer, server_max_mux: u16) -> Option<Self> {
        let limit = offer.0.params.mux_limit?.min(server_max_mux);
        if limit == 0 {
            return None;
        }
        Some(Self(Envelope {
            kind: Kind::Accept,
            caps: Capabilities::MUX_LIMIT,
            offer_id: offer.0.offer_id,
            params: Params {
                mux_limit: Some(limit),
                ..Params::default()
            },
        }))
    }

    pub fn as_envelope(&self) -> &Envelope {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Accepted {
    pub caps: Capabilities,
    pub params: Params,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OfferScan {
    Absent,
    Present(Offer),
    Invalid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseScan {
    Baseline,
    UnsupportedKnownFields,
    Accepted(Accepted),
}

/// Looks for a single valid, top-level OFFER in already decoded Addons bytes.
pub fn parse_offer_from_addons(raw: &[u8]) -> OfferScan {
    let Some(fields) = scan_fields(raw) else {
        return OfferScan::Invalid;
    };
    match fields.marker {
        None => OfferScan::Absent,
        Some(marker) => match decode_marker(marker, Kind::Offer) {
            Some(envelope) => OfferScan::Present(Offer(envelope)),
            None => OfferScan::Invalid,
        },
    }
}

/// Checks a response's raw Addons against the original OFFER. The caller must
/// first decode the protobuf to distinguish outer wire errors from negotiation.
pub fn parse_response_from_addons(raw: &[u8], offer: &Offer) -> ResponseScan {
    scan_response(raw, Some(offer))
}

pub(super) fn scan_response(raw: &[u8], offer: Option<&Offer>) -> ResponseScan {
    let Some(fields) = scan_fields(raw) else {
        return ResponseScan::UnsupportedKnownFields;
    };
    if fields.known {
        return ResponseScan::UnsupportedKnownFields;
    }
    if let (Some(offer), Some(marker)) = (offer, fields.marker)
        && let Some(envelope) = decode_marker(marker, Kind::Accept)
        && let Some(accepted) = envelope.accepted_for(offer)
    {
        return ResponseScan::Accepted(accepted);
    }
    ResponseScan::Baseline
}

fn decode_marker(bytes: &[u8], kind: Kind) -> Option<Envelope> {
    let envelope = Envelope::decode(bytes).ok()?;
    (envelope.kind == kind && envelope.caps.contains(Capabilities::MUX_LIMIT)).then_some(envelope)
}

#[derive(Default)]
struct Fields<'a> {
    known: bool,
    // None is absent; an empty slice also represents a malformed/duplicate marker.
    marker: Option<&'a [u8]>,
}

fn scan_fields(mut bytes: &[u8]) -> Option<Fields<'_>> {
    if bytes.len() > MAX_ADDONS_LEN {
        return None;
    }
    let mut fields = Fields::default();
    while !bytes.is_empty() {
        let (tag, wire, canonical_key) = read_key(&mut bytes)?;
        fields.known |= matches!(tag, 1 | 2);
        let mut marker = &[][..];
        if wire == 2 {
            let (len, canonical_len) = read_varint(&mut bytes)?;
            let (value, rest) = bytes.split_at_checked(usize::try_from(len).ok()?)?;
            bytes = rest;
            if canonical_key && canonical_len {
                marker = value;
            }
        } else {
            skip_value(&mut bytes, tag, wire, 0)?;
        }
        if tag == XRC_FIELD_NUMBER {
            fields.marker = Some(if fields.marker.is_some() { &[] } else { marker });
        }
    }
    Some(fields)
}

fn read_key(bytes: &mut &[u8]) -> Option<(u32, u8, bool)> {
    let (key, canonical) = read_varint(bytes)?;
    let key = u32::try_from(key).ok()?;
    let tag = key >> 3;
    (tag != 0).then_some((tag, (key & 7) as u8, canonical))
}

// Protobuf permits overlong varints in legacy fields (prost accepts them).
// Report canonicality independently so they cannot hide a known tag or make
// a noncanonical XRustCore field eligible for negotiation.
fn read_varint(bytes: &mut &[u8]) -> Option<(u64, bool)> {
    let mut value = 0;
    for index in 0..10 {
        let (&byte, rest) = bytes.split_first()?;
        *bytes = rest;
        if index == 9 && byte > 1 {
            return None;
        }
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            return Some((value, index == 0 || byte != 0));
        }
    }
    None
}

fn skip_value(bytes: &mut &[u8], tag: u32, wire: u8, depth: usize) -> Option<()> {
    if depth >= MAX_GROUP_DEPTH {
        return None;
    }
    let len = match wire {
        0 => {
            read_varint(bytes)?;
            return Some(());
        }
        1 => 8,
        2 => usize::try_from(read_varint(bytes)?.0).ok()?,
        3 => loop {
            let (nested_tag, nested_wire, _) = read_key(bytes)?;
            if nested_wire == 4 {
                return (nested_tag == tag).then_some(());
            }
            skip_value(bytes, nested_tag, nested_wire, depth + 1)?;
        },
        5 => 4,
        _ => return None,
    };
    *bytes = bytes.get(len..)?;
    Some(())
}

#[cfg(test)]
mod tests;
