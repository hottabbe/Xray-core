use std::io;

use data_encoding::{Encoding, Specification};
use xrustcore_dns::wire::{
    Header, Message, Name, Question, RCode, Record, RecordClass, RecordData, RecordType,
};
use xrustcore_util::fill_random;

use super::{InvalidMask, TransportError, XdnsDomain};

const TYPES: [RecordType; 4] = [
    RecordType::A,
    RecordType::CNAME,
    RecordType::TXT,
    RecordType::AAAA,
];
const AA: u16 = 0x0400;

/// One validated DNS suffix, including the unpadded query alphabet and
/// the largest binary payload which fits its wire name budget.
pub struct Domain {
    name: String,
    label: usize,
    types: Vec<RecordType>,
    edns: u16,
    encoding: Encoding,
    capacity: usize,
    name_max: usize,
}

impl Domain {
    pub fn new(c: &XdnsDomain) -> Result<Self, TransportError> {
        let bad = || InvalidMask("invalid XDNS domain");
        if !(1..=255).contains(&c.len_limit)
            || !(1..=63).contains(&c.label_limit)
            || !matches!(c.edns0, 0 | 512..=4096)
            || c.types.len() > 256
        {
            return Err(bad());
        }
        let ascii = idna::domain_to_ascii(&c.name).map_err(|_| bad())?;
        if ascii.contains("..") {
            return Err(bad());
        }
        let name = Name::new(ascii.trim_matches('.'))
            .map_err(|_| bad())?
            .to_string();
        let label = c.label_limit as usize;
        let available = (c.len_limit as usize)
            .checked_sub(name.len() + 1)
            .ok_or_else(bad)?;
        let chars = available / (label + 1) * label + (available % (label + 1)).saturating_sub(1);
        let capacity = chars * 5 / 8;
        if capacity < 17 {
            return Err(InvalidMask("XDNS domain cannot carry a poll"));
        }
        let symbols = if c.alphabet.is_empty() {
            "abcdefghijklmnopqrstuvwxyz234567".to_owned()
        } else {
            c.alphabet.to_ascii_lowercase()
        };
        if symbols.len() != 32 || !symbols.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(InvalidMask("invalid XDNS alphabet"));
        }
        let mut spec = Specification::new();
        spec.symbols = symbols;
        let encoding = spec
            .encoding()
            .map_err(|_| InvalidMask("duplicate XDNS alphabet symbols"))?;
        let digits = encoding.encode_len(capacity);
        let name_max = name.len() + 1 + digits + digits.div_ceil(label);
        let mut types = Vec::new();
        for &t in &c.types {
            let t = RecordType(u16::try_from(t).map_err(|_| bad())?);
            if !TYPES.contains(&t) {
                return Err(InvalidMask("unknown XDNS query type"));
            }
            types.push(t);
        }
        Ok(Self {
            name,
            label,
            types,
            edns: c.edns0 as u16,
            encoding,
            capacity,
            name_max,
        })
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn encode(&self, bytes: &[u8]) -> io::Result<String> {
        if bytes.len() > self.capacity || bytes.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let encoded = self.encoding.encode(bytes);
        let mut name = String::with_capacity(self.name_max);
        for label in encoded.as_bytes().chunks(self.label) {
            name.push_str(std::str::from_utf8(label).map_err(io::Error::other)?);
            name.push('.');
        }
        name.push_str(&self.name);
        Ok(name)
    }

    fn prefix<'a>(&self, name: &'a str) -> Option<&'a str> {
        let prefix = name.strip_suffix(&self.name)?.strip_suffix('.')?;
        (!prefix.is_empty()).then_some(prefix)
    }

    pub fn decode(&self, name: &str) -> Option<Vec<u8>> {
        let name = Name::new(name).ok()?;
        let prefix = self.prefix(name.as_str())?;
        let encoded: Vec<_> = prefix.bytes().filter(|b| *b != b'.').collect();
        self.encoding
            .decode(&encoded)
            .ok()
            .filter(|v| v.len() <= self.capacity)
    }

    pub(super) fn uplink_limit(&self) -> usize {
        (self.capacity - 15) * 255
    }

    pub(super) fn queries(
        &self,
        client: [u8; 8],
        serial: &mut u8,
        data: &[u8],
    ) -> io::Result<Vec<Message>> {
        // An omitted types list sends TXT but accepts all four types on
        // the authoritative side (Go NewClient vs NewServer).
        let qtype = fastrand::choice(self.types.iter())
            .copied()
            .unwrap_or(RecordType::TXT);
        let tag = TYPES
            .iter()
            .position(|t| *t == qtype)
            .ok_or(io::ErrorKind::InvalidInput)? as u8;
        let mut b = Vec::with_capacity(self.capacity);
        b.extend_from_slice(&client);
        b[0] = (b[0] & 0xfc) | tag;
        b.push(if data.is_empty() { 8 } else { 3 });
        b.resize(if data.is_empty() { 17 } else { 12 }, 0);
        fill_random(&mut b[9..])?;
        let query = |raw: &[u8]| -> io::Result<Message> {
            let mut msg = Message::query(&self.encode(raw)?, qtype).map_err(io::Error::other)?;
            if self.edns != 0 {
                msg.additionals.push(Record {
                    name: Name::new(".").map_err(io::Error::other)?,
                    class: RecordClass(self.edns),
                    ttl: 0,
                    data: RecordData::Opt(Vec::new()),
                });
            }
            let mut id = [0; 2];
            fill_random(&mut id)?;
            msg.header.id = u16::from_be_bytes(id);
            Ok(msg)
        };
        if data.len() <= self.capacity - 12 {
            b.extend_from_slice(data);
            return Ok(vec![query(&b)?]);
        }
        let step = self.capacity - 15;
        let count =
            u8::try_from(data.len().div_ceil(step)).map_err(|_| io::ErrorKind::InvalidInput)?;
        *serial = serial.wrapping_add(1);
        b[8] |= 0xc0;
        data.chunks(step)
            .enumerate()
            .map(|(index, chunk)| {
                b.truncate(12);
                b.extend_from_slice(&[*serial, index as u8, count]);
                b.extend_from_slice(chunk);
                query(&b)
            })
            .collect()
    }

    fn width(&self, t: RecordType) -> usize {
        match t {
            RecordType::A => 4,
            RecordType::AAAA => 16,
            RecordType::CNAME => self.capacity,
            _ => 0,
        }
    }

    pub(super) fn answers(&self, msg: Message) -> Option<Vec<Vec<u8>>> {
        let [q] = msg.questions.as_slice() else {
            return None;
        };
        if !msg.header.is_response()
            || msg.header.is_truncated()
            || msg.rcode() != RCode::NO_ERROR
            || q.class != RecordClass::IN
            || self.prefix(q.name.as_str()).is_none()
            || (q.qtype == RecordType::TXT && msg.answers.len() != 1)
        {
            return None;
        }
        let mut pieces = Vec::new();
        for answer in msg.answers {
            if answer.name != q.name
                || answer.data.record_type() != q.qtype
                || answer.class != RecordClass::IN
            {
                continue;
            }
            let part = match answer.data {
                RecordData::A(ip) => ip.octets().to_vec(),
                RecordData::Aaaa(ip) => ip.octets().to_vec(),
                RecordData::Cname(name) => self.decode(name.as_str())?,
                RecordData::Txt(txt) => return unpack(&txt.concat()),
                _ => continue,
            };
            if part.is_empty() || pieces.len() == 255 {
                return None;
            }
            pieces.push(part);
        }
        pieces.sort_unstable_by_key(|p| p[0]);
        if usize::from(*pieces.first()?.get(1)?) != pieces.len() {
            return None;
        }
        let mut body = Vec::new();
        for (i, part) in pieces.iter().enumerate() {
            if usize::from(part[0]) != i {
                return None;
            }
            body.extend_from_slice(&part[1 + usize::from(i == 0)..]);
            if body.len() > super::UDP_SIZE {
                return None;
            }
        }
        unpack(&body)
    }
}

// Downlink is a batch, not a byte stream. A/AAAA may leave zero fill after
// the last member, whose length has both high bits set.
fn unpack(mut b: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut result = Vec::new();
    while let [high, low, rest @ ..] = b {
        let n = usize::from(u16::from_be_bytes([high & 63, *low]));
        if n == 0 || !matches!(high & 0xc0, 0 | 0xc0) || result.len() >= 128 {
            return None;
        }
        let (data, tail) = rest.split_at_checked(n)?;
        result.push(data.to_vec());
        if high & 0xc0 == 0xc0 {
            return Some(result);
        }
        b = tail;
    }
    None
}

pub(super) struct Request {
    pub client: [u8; 8],
    pub fragment: Option<[u8; 3]>,
    pub payload: Vec<u8>,
    pub response: Response,
}

pub(super) struct Response {
    question: Vec<u8>,
    qtype: RecordType,
    domain: usize,
    edns: u16,
    pub capacity: usize,
}

fn fail(msg: &Message, code: RCode, authoritative: bool) -> Vec<u8> {
    Message {
        header: Header {
            id: msg.header.id,
            flags: Header::RESPONSE
                | (msg.header.flags & 0x7900)
                | code.0
                | if authoritative { AA } else { 0 },
        },
        questions: if msg.questions.len() == 1 {
            msg.questions.clone()
        } else {
            Vec::new()
        },
        ..Default::default()
    }
    .to_bytes()
    .unwrap_or_default()
}

/// Parse a query or return the appropriate small negative DNS reply. An
/// empty error means the input was not a DNS request and should be ignored.
pub(super) fn request(domains: &[Domain], wire: &[u8]) -> Result<Request, Vec<u8>> {
    let msg = Message::parse(wire).map_err(|_| Vec::new())?;
    if msg.header.is_response() {
        return Err(Vec::new());
    }
    if msg.header.opcode() != 0 {
        return Err(fail(&msg, RCode::NOT_IMP, false));
    }
    let [q] = msg.questions.as_slice() else {
        return Err(fail(&msg, RCode::FORM_ERR, false));
    };
    let mut edns = 0;
    for rr in &msg.additionals {
        if matches!(rr.data, RecordData::Opt(_)) {
            if edns != 0 {
                return Err(fail(&msg, RCode::FORM_ERR, false));
            }
            edns = rr.class.0.clamp(512, 4096);
            if rr.ttl & 0xff0000 != 0 {
                let mut out = fail(&msg, RCode::NO_ERROR, false);
                append_opt(&mut out, edns, 1 << 24);
                return Err(out);
            }
        }
    }
    let (index, domain) = domains
        .iter()
        .enumerate()
        .find(|(_, d)| d.prefix(q.name.as_str()).is_some())
        .ok_or_else(|| fail(&msg, RCode::NX_DOMAIN, false))?;
    let empty = || fail(&msg, RCode::NO_ERROR, true);
    let types = if domain.types.is_empty() {
        &TYPES[..]
    } else {
        &domain.types
    };
    if !types.contains(&q.qtype) || q.class != RecordClass::IN {
        return Err(empty());
    }
    let mut raw = domain.decode(q.name.as_str()).ok_or_else(empty)?;
    if raw.len() < 9 || TYPES[usize::from(raw[0] & 3)] != q.qtype {
        return Err(empty());
    }
    raw[0] &= 0xfc;
    let client = raw[..8].try_into().map_err(|_| empty())?;
    let (fragment, offset) = match raw[8] {
        8 if raw.len() == 17 => (None, 17),
        3 if raw.len() > 12 => (None, 12),
        0xc3 if raw.len() > 15 && raw[14] >= 2 && raw[13] < raw[14] => {
            (Some([raw[12], raw[13], raw[14]]), 15)
        }
        _ => return Err(empty()),
    };
    // The first question cannot be compressed. Echo its original case,
    // including the resolver's DNS 0x20 randomization.
    let mut question = wire
        .get(..12 + q.name.as_str().len() + 5)
        .ok_or_else(empty)?
        .to_vec();
    question[2..4].copy_from_slice(&(Header::RESPONSE | AA).to_be_bytes());
    question[6..12].fill(0);
    let capacity = capacity(domain, q, question.len(), edns);
    Ok(Request {
        client,
        fragment,
        payload: raw.split_off(offset),
        response: Response {
            question,
            qtype: q.qtype,
            domain: index,
            edns,
            capacity,
        },
    })
}

fn capacity(domain: &Domain, q: &Question, size: usize, edns: u16) -> usize {
    let max = usize::from(edns.min(domain.edns).max(512));
    let left = max.saturating_sub(size + if edns == 0 { 0 } else { 11 });
    if q.qtype == RecordType::TXT {
        let bytes = left.saturating_sub(12);
        return bytes.saturating_sub(bytes.div_ceil(255));
    }
    let width = domain.width(q.qtype);
    let length = if q.qtype == RecordType::CNAME {
        domain.name_max
    } else {
        width
    };
    ((left / (12 + length)).min(255) * (width - 1)).saturating_sub(1)
}

fn append_opt(wire: &mut Vec<u8>, size: u16, ttl: u32) {
    wire[11] = 1;
    wire.extend_from_slice(&[0, 0, 41]);
    wire.extend_from_slice(&size.to_be_bytes());
    wire.extend_from_slice(&ttl.to_be_bytes());
    wire.extend_from_slice(&[0, 0]);
}

impl Response {
    // Message::to_bytes is deliberately uncompressed. For responses the
    // two-byte owner pointers are part of the Go capacity calculation.
    pub(super) fn encode(self, domains: &[Domain], data: &[u8]) -> io::Result<Vec<u8>> {
        if data.len() > self.capacity {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut wire = self.question;
        let domain = &domains[self.domain];
        let mut answer = |rdata: &[u8]| {
            wire[7] += 1;
            wire.extend_from_slice(&[0xc0, 12]);
            wire.extend_from_slice(&self.qtype.0.to_be_bytes());
            wire.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            wire.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            wire.extend_from_slice(rdata);
        };
        if self.qtype == RecordType::TXT {
            let mut txt = Vec::new();
            for part in data.chunks(255) {
                txt.push(part.len() as u8);
                txt.extend_from_slice(part);
            }
            answer(&txt);
        } else if !data.is_empty() {
            let width = domain.width(self.qtype);
            let count = (data.len() + 1).div_ceil(width - 1);
            let mut body = vec![count as u8];
            body.extend_from_slice(data);
            for (index, chunk) in body.chunks(width - 1).enumerate() {
                let mut part = vec![index as u8];
                part.extend_from_slice(chunk);
                if self.qtype == RecordType::CNAME {
                    let mut rdata = Vec::new();
                    let name = domain.encode(&part)?;
                    for label in name.split('.') {
                        rdata.push(label.len() as u8);
                        rdata.extend_from_slice(label.as_bytes());
                    }
                    answer(&rdata);
                } else {
                    part.resize(width, 0);
                    answer(&part);
                }
            }
        }
        if self.edns != 0 {
            append_opt(&mut wire, self.edns, 0);
        }
        Ok(wire)
    }
}
