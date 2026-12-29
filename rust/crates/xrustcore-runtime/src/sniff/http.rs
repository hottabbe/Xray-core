use std::{net::Ipv6Addr, str};

use super::{Detection, Sniffed};

const LIMIT: usize = 8192;
const METHODS: [&[u8]; 7] = [
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"CONNECT ",
];

pub(super) fn sniff(bytes: &[u8]) -> Detection {
    let bytes = &bytes[..bytes.len().min(LIMIT)];
    let Some(method) = METHODS.iter().find(|method| {
        let len = method.len().min(bytes.len());
        method[..len].eq_ignore_ascii_case(&bytes[..len])
    }) else {
        return Detection::NotMatched;
    };
    match parse(bytes, method) {
        Ok(Some(domain)) => Detection::Matched(Sniffed {
            protocol: "http1",
            domain: Some(domain),
        }),
        Ok(None) if bytes.len() < LIMIT => Detection::NeedMore,
        _ => Detection::NotMatched,
    }
}

fn parse(bytes: &[u8], method: &[u8]) -> Result<Option<String>, ()> {
    let mut lines = bytes.split_inclusive(|&byte| byte == b'\n');
    let Some(line) = lines.next().and_then(complete_line) else {
        return Ok(None);
    };
    let line = str::from_utf8(line.get(method.len()..).ok_or(())?).map_err(|_| ())?;
    let (target, version) = line.split_once(' ').ok_or(())?;
    if target.is_empty()
        || !target.bytes().all(|byte| byte.is_ascii_graphic())
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
    {
        return Err(());
    }
    for line in lines {
        let Some(line) = complete_line(line) else {
            return Ok(None);
        };
        if line.is_empty() {
            // Absolute-form without a Host field (e.g. HTTP/1.0).
            let (scheme, rest) = target.split_once("://").ok_or(())?;
            if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
                return authority(rest.split(['/', '?', '#']).next().ok_or(())?)
                    .map(Some)
                    .ok_or(());
            }
            return Err(());
        }
        let colon = line.iter().position(|&byte| byte == b':').ok_or(())?;
        if line[..colon].eq_ignore_ascii_case(b"host") {
            // Match Go: the Host field is authoritative even in absolute-form.
            let value = str::from_utf8(&line[colon + 1..]).map_err(|_| ())?;
            return authority(value.trim()).map(Some).ok_or(());
        }
    }
    Ok(None)
}

fn complete_line(bytes: &[u8]) -> Option<&[u8]> {
    let bytes = bytes.strip_suffix(b"\n")?;
    Some(bytes.strip_suffix(b"\r").unwrap_or(bytes))
}

fn authority(raw: &str) -> Option<String> {
    let (host, port) = if let Some(raw) = raw.strip_prefix('[') {
        let (host, rest) = raw.split_once(']')?;
        host.parse::<Ipv6Addr>().ok()?;
        let port = if rest.is_empty() {
            None
        } else {
            Some(rest.strip_prefix(':')?)
        };
        (host, port)
    } else {
        let (host, port) = raw
            .split_once(':')
            .map_or((raw, None), |(host, port)| (host, Some(port)));
        if !super::valid_name(host) {
            return None;
        }
        (host, port)
    };
    if let Some(port) = port.filter(|port| !port.is_empty()) {
        port.parse::<u16>().ok()?;
    }
    Some(host.to_ascii_lowercase())
}
