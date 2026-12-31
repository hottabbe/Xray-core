use super::HttpError;

/// One HTTP header field preserving its original name casing and order.
#[derive(Clone, Eq, PartialEq)]
pub struct Header {
    /// Field name as received or constructed.
    pub name: String,
    /// Field value with surrounding optional whitespace removed on decode.
    pub value: String,
}

impl std::fmt::Debug for Header {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = if xrustcore_util::is_sensitive_header(&self.name) {
            "<redacted>"
        } else {
            &self.value
        };
        f.debug_struct("Header")
            .field("name", &self.name)
            .field("value", &value)
            .finish()
    }
}

/// Ordered HTTP header list with case-insensitive name lookup.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Headers {
    entries: Vec<Header>,
}

impl Headers {
    /// Creates an empty header list.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns all header fields in insertion order.
    pub fn entries(&self) -> &[Header] {
        &self.entries
    }

    /// Returns the number of header fields.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true when no header fields are present.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the first value for `name`, comparing names case-insensitively.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value.as_str())
    }

    /// Returns all values for `name` in insertion order.
    pub fn get_all(&self, name: &str) -> Vec<&str> {
        self.entries
            .iter()
            .filter(|header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value.as_str())
            .collect()
    }

    /// Reports whether at least one header with `name` exists.
    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// Replaces all existing values for `name` with one value.
    ///
    /// Validation is performed when the message is encoded, so invalid values
    /// can be detected without panicking.
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        self.entries
            .retain(|header| !header.name.eq_ignore_ascii_case(&name));
        self.entries.push(Header {
            name,
            value: value.into(),
        });
    }

    /// Appends a header without removing existing fields with the same name.
    pub fn append(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.entries.push(Header {
            name: name.into(),
            value: value.into(),
        });
    }

    /// Removes all header fields named `name` case-insensitively.
    pub fn remove(&mut self, name: &str) {
        self.entries
            .retain(|header| !header.name.eq_ignore_ascii_case(name));
    }

    pub(super) fn retain(&mut self, keep: impl FnMut(&Header) -> bool) {
        self.entries.retain(keep);
    }
}

impl xrustcore_util::browser::HeaderTarget for Headers {
    fn header(&self, name: &str) -> Option<&str> {
        self.get(name)
    }

    fn has_header(&self, name: &str) -> bool {
        self.contains(name)
    }

    fn set_header(&mut self, name: &str, value: &str) {
        self.set(name, value);
    }

    fn remove_header(&mut self, name: &str) {
        self.remove(name);
    }
}

pub(crate) fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

pub(crate) fn is_token(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(is_token_byte)
}

pub(crate) fn is_field_value(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte == b'\t' || (byte >= 0x20 && byte != 0x7f))
}

pub(crate) fn encode_header(header: &Header, output: &mut Vec<u8>) -> Result<(), HttpError> {
    if !is_token(&header.name) {
        return Err(HttpError::InvalidHeaderName);
    }
    if !is_field_value(&header.value) {
        return Err(HttpError::InvalidHeaderValue);
    }
    output.extend_from_slice(header.name.as_bytes());
    output.extend_from_slice(b": ");
    output.extend_from_slice(header.value.as_bytes());
    output.extend_from_slice(b"\r\n");
    Ok(())
}

pub(crate) fn parse_header_line(line: &[u8]) -> Result<Header, HttpError> {
    let colon = line
        .iter()
        .position(|&byte| byte == b':')
        .ok_or(HttpError::InvalidHeaderLine)?;
    let name_bytes = line.get(..colon).ok_or(HttpError::InvalidHeaderLine)?;
    let value_bytes = line.get(colon + 1..).ok_or(HttpError::InvalidHeaderLine)?;
    let name = std::str::from_utf8(name_bytes).map_err(|_| HttpError::InvalidHeaderName)?;
    if !is_token(name) {
        return Err(HttpError::InvalidHeaderName);
    }
    let mut start = 0usize;
    let mut end = value_bytes.len();
    while start < end
        && value_bytes
            .get(start)
            .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        start += 1;
    }
    while end > start
        && value_bytes
            .get(end - 1)
            .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        end -= 1;
    }
    let trimmed = value_bytes
        .get(start..end)
        .ok_or(HttpError::InvalidHeaderValue)?;
    let value = std::str::from_utf8(trimmed).map_err(|_| HttpError::InvalidHeaderValue)?;
    if !is_field_value(value) {
        return Err(HttpError::InvalidHeaderValue);
    }
    Ok(Header {
        name: name.to_owned(),
        value: value.to_owned(),
    })
}
