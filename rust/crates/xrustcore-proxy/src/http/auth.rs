use xrustcore_util::base64::STANDARD;

use super::HttpError;

/// HTTP Basic proxy credentials.
#[derive(Clone, Eq, PartialEq)]
pub struct BasicAuth {
    /// Username before the first colon.
    pub username: String,
    /// Password after the first colon (may itself contain colons).
    pub password: String,
}

impl std::fmt::Debug for BasicAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BasicAuth")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl BasicAuth {
    /// Creates credentials from username and password strings.
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }

    /// Formats the `Proxy-Authorization` header value (`Basic base64(user:pass)`).
    pub fn to_header_value(&self) -> String {
        let mut raw = String::with_capacity(self.username.len() + 1 + self.password.len());
        raw.push_str(&self.username);
        raw.push(':');
        raw.push_str(&self.password);
        let encoded = STANDARD.encode(raw.as_bytes());
        let mut header = String::with_capacity(6 + encoded.len());
        header.push_str("Basic ");
        header.push_str(&encoded);
        header
    }

    /// Checks credentials using a comparison without secret-dependent branches.
    ///
    /// Comparison time still depends on the lengths of the supplied strings.
    pub fn matches(&self, username: &str, password: &str) -> bool {
        let username_ok = constant_time_eq(self.username.as_bytes(), username.as_bytes());
        let password_ok = constant_time_eq(self.password.as_bytes(), password.as_bytes());
        username_ok & password_ok
    }
}

pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (&left_byte, &right_byte) in left.iter().zip(right) {
        difference |= left_byte ^ right_byte;
    }
    difference == 0
}

/// Encodes credentials as a `Proxy-Authorization`/`Authorization` value.
pub fn encode_basic_authorization(auth: &BasicAuth) -> String {
    auth.to_header_value()
}

/// Parses and decodes an HTTP Basic authorization header value.
///
/// Matching Go's `parseBasicAuth` in `proxy/http/server.go`, the scheme prefix
/// is the exact `"Basic "` string and the decoded bytes must contain a colon;
/// the first colon separates username and password.
pub fn parse_basic_authorization(value: &str) -> Result<BasicAuth, HttpError> {
    let payload = value
        .strip_prefix("Basic ")
        .ok_or(HttpError::UnsupportedAuthScheme)?;
    let decoded = STANDARD
        .decode(payload)
        .map_err(|error| HttpError::InvalidBase64(error.to_string()))?;
    let colon = decoded
        .iter()
        .position(|&byte| byte == b':')
        .ok_or(HttpError::MissingAuthSeparator)?;
    let username_bytes = decoded
        .get(..colon)
        .ok_or(HttpError::MissingAuthSeparator)?;
    let password_bytes = decoded
        .get(colon + 1..)
        .ok_or(HttpError::MissingAuthSeparator)?;
    let username = std::str::from_utf8(username_bytes)
        .map_err(|_| HttpError::InvalidUtf8("Basic username"))?
        .to_owned();
    let password = std::str::from_utf8(password_bytes)
        .map_err(|_| HttpError::InvalidUtf8("Basic password"))?
        .to_owned();
    Ok(BasicAuth { username, password })
}

/// Parses a Basic authorization value and verifies it against credentials.
pub fn verify_basic_authorization(
    value: &str,
    username: &str,
    password: &str,
) -> Result<bool, HttpError> {
    Ok(parse_basic_authorization(value)?.matches(username, password))
}
