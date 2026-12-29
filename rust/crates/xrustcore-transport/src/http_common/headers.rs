use std::collections::HashMap;

use percent_encoding::{AsciiSet, CONTROLS};

use super::{browser_agent, chrome_version, days};

pub(crate) const ESCAPE: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'<')
    .add(b'>')
    .add(b'\\')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');
pub(crate) const GO_PATH: &AsciiSet = &ESCAPE
    .add(b'%')
    .add(b'?')
    .add(b'!')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'[')
    .add(b']');

pub(crate) fn insert(values: &mut HashMap<String, String>, name: &str, value: &str) {
    if !values.keys().any(|k| k.eq_ignore_ascii_case(name)) {
        values.insert(name.to_owned(), value.to_owned());
    }
}

#[derive(PartialEq, Eq)]
pub(crate) enum Profile {
    WebSocket,
    HttpUpgrade,
    Fetch,
}

// common/utils/browser.go, TryDefaultHeadersWith(..., "ws" or "fetch"). As in the M1
// HTTP header builder use the start of the rollout, without CPU-specific lag.
pub(crate) fn defaults(values: &mut HashMap<String, String>, profile: Profile) {
    let ua = values
        .keys()
        .find(|k| k.eq_ignore_ascii_case("user-agent"))
        .cloned()
        .unwrap_or_else(|| "User-Agent".to_owned());
    let browser = values.get(&ua).map(String::as_str).unwrap_or("chrome");
    let days = days();
    let safari = browser == "safari";
    let chromium = matches!(browser, "chrome" | "edge");
    let agent = match browser {
        "chrome" | "edge" => {
            let edge = browser == "edge";
            let agent = browser_agent(browser, days);
            let major = chrome_version(days);
            insert(values, "Sec-CH-UA", &hints(major, edge));
            insert(values, "Sec-CH-UA-Mobile", "?0");
            insert(values, "Sec-CH-UA-Platform", "\"Windows\"");
            insert(values, "DNT", "1");
            agent
        }
        "firefox" => browser_agent(browser, days),
        "safari" => "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Safari/605.1.15".to_owned(),
        "golang" => {
            values.remove(&ua);
            if profile != Profile::WebSocket {
                insert(values, "User-Agent", "Go-http-client/1.1");
            }
            return;
        }
        "curl" => {
            values.insert(ua, format!("curl/8.{}.0", days.saturating_sub(19436 + 60) / 57));
            return;
        }
        _ => return,
    };
    values.insert(ua, agent);
    let fetch = profile == Profile::Fetch;
    if fetch && (chromium || safari) {
        insert(values, "Priority", if safari { "u=3, i" } else { "u=1, i" });
    }
    for (name, value) in [
        ("Accept-Language", "en-US,en;q=0.9"),
        ("Sec-Fetch-Mode", if fetch { "cors" } else { "websocket" }),
        (
            "Sec-Fetch-Dest",
            if safari && !fetch {
                "websocket"
            } else {
                "empty"
            },
        ),
        ("Sec-Fetch-Site", "same-origin"),
        ("Cache-Control", "no-cache"),
        ("Pragma", "no-cache"),
        ("Accept", "*/*"),
    ] {
        insert(values, name, value);
    }
}

fn hints(major: usize, edge: bool) -> String {
    const SEP: &[u8] = b" (:-./);=?_";
    let a = SEP[major % SEP.len()] as char;
    let b = SEP[(major + 1) % SEP.len()] as char;
    let version = [8, 99, 24][major % 3];
    let brand = if edge {
        "Microsoft Edge"
    } else {
        "Google Chrome"
    };
    let order = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let [grease, chromium, product] = order[major % order.len()];
    let mut hints = [const { String::new() }; 3];
    hints[grease] = format!(r#""Not{a}A{b}Brand";v="{version}""#);
    hints[chromium] = format!(r#""Chromium";v="{major}""#);
    hints[product] = format!(r#""{brand}";v="{major}""#);
    hints.join(", ")
}
