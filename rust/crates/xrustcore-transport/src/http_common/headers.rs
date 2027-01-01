use std::collections::HashMap;

use percent_encoding::{AsciiSet, CONTROLS};
use xrustcore_util::{
    browser::{HeaderTarget, HeaderVariant, try_default_headers},
    http::h2::Browser,
};
use xrustcore_utls::ClientHelloSpec;

pub(crate) fn browser(fingerprint: &str) -> (Browser, &'static str) {
    match ClientHelloSpec::from_fingerprint(fingerprint) {
        Ok(spec) if spec.firefox() => (Browser::Firefox, "firefox"),
        Ok(spec) if spec.safari() => (Browser::Safari, "safari"),
        // Go maps the legacy ClientHello IDs to the same HTTP identity.
        _ => match fingerprint {
            "hellofirefox_55" | "hellofirefox_56" | "hellofirefox_63" | "hellofirefox_65"
            | "hellofirefox_99" | "hellofirefox_102" | "hellofirefox_105" | "hellofirefox_120" => {
                (Browser::Firefox, "firefox")
            }
            "hellosafari_16_0" => (Browser::Safari, "safari"),
            _ => (Browser::Chromium, "chrome"),
        },
    }
}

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
    BrowserFetch,
}

// common/utils/browser.go TryDefaultHeadersWith for WS/HTTPUpgrade ("ws") and "fetch".
pub(crate) fn defaults(values: &mut HashMap<String, String>, profile: Profile) {
    let golang = values
        .iter()
        .any(|(key, value)| key.eq_ignore_ascii_case("User-Agent") && value == "golang");
    let variant = match profile {
        Profile::WebSocket | Profile::HttpUpgrade => HeaderVariant::WebSocket,
        Profile::Fetch | Profile::BrowserFetch => HeaderVariant::Fetch,
    };
    try_default_headers(&mut TransportHeaders(values), variant);
    if golang && matches!(profile, Profile::Fetch | Profile::HttpUpgrade) {
        // Go's HTTP client injects its default User-Agent after the helper
        // removes the alias; raw WebSocket handshakes do not.
        insert(values, "User-Agent", "Go-http-client/1.1");
    }
}

struct TransportHeaders<'a>(&'a mut HashMap<String, String>);

impl HeaderTarget for TransportHeaders<'_> {
    fn header(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn has_header(&self, name: &str) -> bool {
        self.0.keys().any(|key| key.eq_ignore_ascii_case(name))
    }

    fn set_header(&mut self, name: &str, value: &str) {
        if let Some((_, existing)) = self
            .0
            .iter_mut()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
        {
            *existing = value.to_owned();
        } else {
            self.0.insert(name.to_owned(), value.to_owned());
        }
    }

    fn remove_header(&mut self, name: &str) {
        self.0.retain(|key, _| !key.eq_ignore_ascii_case(name));
    }
}
