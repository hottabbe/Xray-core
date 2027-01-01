//! Header presentation for Xray's browser-style client profiles.

use crate::{client::Browser, frame::Pseudo, hpack::Header};
use http::{header, HeaderMap, HeaderName, HeaderValue};

pub(crate) const DEFAULT_USER_AGENT: HeaderValue = HeaderValue::from_static("Go-http-client/2.0");

const CHROMIUM: &str = "content-length pragma cache-control * sec-ch-ua-platform user-agent \
    sec-ch-ua dnt content-type sec-ch-ua-mobile accept origin sec-fetch-site \
    sec-fetch-mode sec-fetch-dest referer accept-encoding accept-language cookie priority";
const FIREFOX: &str = "user-agent accept accept-language accept-encoding referer * content-type \
    authorization content-length origin cookie upgrade-insecure-requests sec-fetch-dest \
    sec-fetch-mode sec-fetch-site sec-fetch-user priority pragma cache-control te";
const SAFARI: &str = "accept sec-fetch-site pragma * sec-fetch-mode user-agent referer \
    sec-fetch-dest authorization cache-control accept-language priority accept-encoding cookie";
const SAFARI_BODY: &str = "accept content-type origin pragma * sec-fetch-site content-length \
    sec-fetch-mode user-agent referer sec-fetch-dest authorization cache-control accept-language \
    priority accept-encoding cookie";
const SAFARI_NAVIGATION: &str = "sec-fetch-dest user-agent accept sec-fetch-site * sec-fetch-mode \
    accept-language priority accept-encoding cookie";

pub(crate) fn prepare_headers(fields: &mut HeaderMap, browser: Browser, not_connect: bool) {
    if let Some(first) = fields.get(header::USER_AGENT).cloned() {
        fields.insert(header::USER_AGENT, first);
    }
    if browser == Browser::Firefox {
        fields.remove(header::TE);
        if not_connect {
            fields.insert(header::TE, HeaderValue::from_static("trailers"));
        }
    }

    if fields
        .get_all(header::COOKIE)
        .iter()
        .any(|cookie| cookie.as_bytes().contains(&b';'))
    {
        let cookies: Vec<_> = fields
            .get_all(header::COOKIE)
            .iter()
            .flat_map(split_cookies)
            .collect();
        fields.remove(header::COOKIE);
        for value in cookies {
            fields.append(header::COOKIE, value);
        }
    }
}

fn split_cookies(value: &HeaderValue) -> impl Iterator<Item = HeaderValue> + '_ {
    let mut pieces = value.as_bytes().split(|byte| *byte == b';').peekable();
    let mut first = true;
    std::iter::from_fn(move || {
        let mut part = pieces.next()?;
        if !std::mem::replace(&mut first, false) {
            let start = part.iter().take_while(|&&byte| byte == b' ').count();
            part = &part[start..];
        }
        if part.is_empty() && pieces.peek().is_none() {
            return None;
        }
        let mut cookie = HeaderValue::from_bytes(part).expect("valid cookie");
        cookie.set_sensitive(value.is_sensitive());
        Some(cookie)
    })
}

pub(crate) fn header_order(
    browser: Browser,
    pseudo: Pseudo,
    fields: HeaderMap,
    has_body: bool,
) -> Vec<Header<Option<HeaderName>>> {
    let order = match browser {
        Browser::Chromium => CHROMIUM,
        Browser::Firefox => FIREFOX,
        Browser::Safari if fields.get_all("sec-fetch-mode").iter().eq(["navigate"]) => {
            SAFARI_NAVIGATION
        }
        Browser::Safari if has_body => SAFARI_BODY,
        Browser::Safari => SAFARI,
    };
    let mut headers = Vec::with_capacity(fields.len() + 5);
    headers.extend(pseudo.method.map(Header::Method));
    let [first, second, third] = match browser {
        Browser::Chromium => [
            pseudo.authority.map(Header::Authority),
            pseudo.scheme.map(Header::Scheme),
            pseudo.path.map(Header::Path),
        ],
        Browser::Firefox => [
            pseudo.path.map(Header::Path),
            pseudo.authority.map(Header::Authority),
            pseudo.scheme.map(Header::Scheme),
        ],
        Browser::Safari => [
            pseudo.scheme.map(Header::Scheme),
            pseudo.authority.map(Header::Authority),
            pseudo.path.map(Header::Path),
        ],
    };
    headers.extend(
        [first, second, third, pseudo.protocol.map(Header::Protocol)]
            .into_iter()
            .flatten(),
    );

    let mut names: Vec<_> = fields
        .keys()
        .map(|name| {
            let rank = order
                .split_ascii_whitespace()
                .position(|candidate| candidate == name.as_str())
                .unwrap_or_else(|| {
                    order
                        .split_ascii_whitespace()
                        .position(|candidate| candidate == "*")
                        .unwrap()
                });
            (rank, name)
        })
        .collect();
    names.sort_unstable_by(|(a, n), (b, m)| (a, n.as_str()).cmp(&(b, m.as_str())));
    for (_, name) in names {
        headers.extend(
            fields
                .get_all(name)
                .iter()
                .filter(|value| *name != header::USER_AGENT || !value.is_empty())
                .map(|value| Header::Field {
                    name: Some(name.clone()),
                    value: value.clone(),
                }),
        );
    }
    if !fields.contains_key(header::USER_AGENT) {
        headers.push(Header::Field {
            name: Some(header::USER_AGENT),
            value: DEFAULT_USER_AGENT,
        });
    }
    headers
}

pub(crate) fn weight(browser: Browser, fields: &HeaderMap) -> Option<u8> {
    let urgency = fields
        .get("priority")
        .and_then(|value| value.to_str().ok())
        .and_then(urgency);
    match browser {
        Browser::Chromium => Some((2559 * (7 - u32::from(urgency.unwrap_or(1).min(5))) / 70) as u8),
        Browser::Firefox => Some(if urgency == Some(0) { 41 } else { 21 }),
        Browser::Safari => None,
    }
}

pub(crate) fn window_hold(browser: Browser, window: u32, connection: bool) -> u32 {
    match browser {
        Browser::Chromium => window / 2 - window / 64,
        Browser::Firefox => (window / 3).saturating_sub(1),
        Browser::Safari if connection => (window / 2).saturating_sub(1),
        Browser::Safari => (window / 2).min(500_000).saturating_sub(1),
    }
}

fn urgency(value: &str) -> Option<u8> {
    let mut quoted = false;
    let mut escaped = false;
    let mut inner = false;
    value
        .split(|c| {
            if escaped {
                escaped = false;
            } else if c == '\\' && quoted {
                escaped = true;
            } else if c == '"' {
                quoted = !quoted;
            } else if !quoted {
                match c {
                    '(' => inner = true,
                    ')' => inner = false,
                    ',' if !inner => return true,
                    _ => {}
                }
            }
            false
        })
        .filter_map(|member| {
            let (key, value) = member.trim().split_once('=')?;
            if key != "u" {
                return None;
            }
            let integer = value.split(';').next()?.trim().parse::<i64>().ok()?;
            u8::try_from(integer).ok().filter(|&value| value <= 7)
        })
        .last()
}
