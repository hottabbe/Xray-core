use super::{Detection, MAX_PREFIX, Sniffed, valid_name};

const RECORD_LIMIT: usize = 16_384;

pub(super) fn sniff(mut bytes: &[u8]) -> Detection {
    let mut fragments = Vec::new();
    // Bound reassembly work even if a peer sends one handshake byte per record.
    for _ in 0..64 {
        if bytes.first().is_some_and(|&byte| byte != 0x16)
            || bytes.get(1).is_some_and(|&major| major != 3)
            || bytes.get(2).is_some_and(|&minor| !valid_minor(minor))
        {
            return Detection::NotMatched;
        }
        let Some(&[_, _, _, high, low, ..]) = bytes.get(..5) else {
            return Detection::NeedMore;
        };
        let len = usize::from(u16::from_be_bytes([high, low]));
        if len == 0 || len > RECORD_LIMIT {
            return Detection::NotMatched;
        }
        let available = &bytes[5..bytes.len().min(5 + len)];
        if fragments.is_empty() {
            let result = client_hello(available, "tls");
            if result == Detection::NotMatched
                || bytes.len() >= 5 + len && result != Detection::NeedMore
            {
                return result;
            }
        }
        if bytes.len() < 5 + len {
            return Detection::NeedMore;
        }
        fragments.extend_from_slice(available);
        let result = client_hello(&fragments, "tls");
        if result != Detection::NeedMore {
            return result;
        }
        bytes = &bytes[5 + len..];
    }
    Detection::NotMatched
}

pub(super) fn client_hello(bytes: &[u8], protocol: &'static str) -> Detection {
    if bytes.first().is_some_and(|&kind| kind != 1) {
        return Detection::NotMatched;
    }
    let [_, high, mid, low, rest @ ..] = bytes else {
        return Detection::NeedMore;
    };
    let len = u32::from_be_bytes([0, *high, *mid, *low]) as usize;
    if !(38..=MAX_PREFIX - 4).contains(&len) {
        return Detection::NotMatched;
    }
    let Some(hello) = rest.get(..len) else {
        return Detection::NeedMore;
    };
    match server_name(hello) {
        Some(domain) => Detection::Matched(Sniffed {
            protocol,
            domain: Some(domain),
        }),
        None => Detection::NotMatched,
    }
}

fn server_name(mut hello: &[u8]) -> Option<String> {
    let header = hello.split_off(..34)?;
    if header[0] != 3 || !valid_minor(header[1]) {
        return None;
    }
    if vector_u8(&mut hello)?.len() > 32 {
        return None;
    }
    let suites = vector_u16(&mut hello)?;
    if suites.is_empty() || !suites.len().is_multiple_of(2) || vector_u8(&mut hello)?.is_empty() {
        return None;
    }
    let mut extensions = vector_u16(&mut hello)?;
    if !hello.is_empty() {
        return None;
    }
    let mut sni = None;
    while !extensions.is_empty() {
        let kind = extensions.split_off(..2)?;
        let mut value = vector_u16(&mut extensions)?;
        if kind != [0, 0] {
            continue;
        }
        if sni.is_some() {
            return None;
        }
        let mut names = vector_u16(&mut value)?;
        if !value.is_empty() {
            return None;
        }
        while let Some((&kind, rest)) = names.split_first() {
            names = rest;
            let name = vector_u16(&mut names)?;
            if kind == 0 {
                let name = std::str::from_utf8(name).ok()?;
                if sni.is_some() || !valid_name(name) || name.ends_with('.') {
                    return None;
                }
                sni = Some(name.to_owned());
            }
        }
        sni.as_ref()?;
    }
    sni
}

fn vector_u8<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (&len, rest) = bytes.split_first()?;
    *bytes = rest;
    bytes.split_off(..usize::from(len))
}

fn vector_u16<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let &[high, low] = bytes.split_off(..2)? else {
        return None;
    };
    bytes.split_off(..usize::from(u16::from_be_bytes([high, low])))
}

fn valid_minor(minor: u8) -> bool {
    (1..=4).contains(&minor)
}
