use std::{borrow::Cow, collections::hash_map::RandomState, hash::BuildHasher};

use regex::{Regex, RegexSet};

use crate::{Domain, MatcherError, domain::Type};

#[derive(Clone, Debug)]
struct SiteEntry {
    kind: Type,
    pattern: String,
    attributes: Vec<String>,
}

#[inline]
fn random_multiplier() -> u64 {
    // An odd multiplier with a high bit set keeps the suffix polynomial from
    // degenerating and is unpredictable across matchers/processes.
    (RandomState::new().hash_one(0u64) | 1 | (1u64 << 32)).wrapping_add(2)
}

#[inline]
fn mix_hash(hash: u64) -> u64 {
    let mut mixed = hash ^ (hash >> 32);
    mixed = mixed.wrapping_mul(0xd6e8_feb8_6659_fd93);
    mixed ^ (mixed >> 32)
}

#[inline]
fn suffix_hash(value: &str, mul: u64) -> u64 {
    let mut hash = 0u64;
    for &byte in value.as_bytes().iter().rev() {
        hash = hash.wrapping_mul(mul).wrapping_add(u64::from(byte));
    }
    hash
}

const DOMAIN_KIND: u8 = 1;
const FULL_KIND: u8 = 2;

/// Compact index of Domain (label suffix) and Full (exact) patterns keyed by a
/// right-to-left polynomial suffix hash. One contiguous byte arena plus a
/// small open-addressed index table avoids one heap allocation and String
/// header per pattern; matching walks a query right-to-left while carrying the
/// hash of each parent suffix and checks the stored kind flags.
#[derive(Clone, Debug)]
pub(crate) struct DomainIndex {
    data: String,
    ends: Vec<u32>,
    fingerprints: Vec<u8>,
    kinds: Vec<u8>,
    slots: Vec<u32>,
    mul: u64,
}

impl Default for DomainIndex {
    fn default() -> Self {
        Self::with_multiplier(random_multiplier())
    }
}

impl DomainIndex {
    fn with_multiplier(mul: u64) -> Self {
        Self {
            data: String::new(),
            ends: Vec::new(),
            fingerprints: Vec::new(),
            kinds: Vec::new(),
            slots: Vec::new(),
            mul,
        }
    }

    fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    #[inline]
    fn pattern(&self, index: usize) -> &str {
        let end = self.ends[index] as usize;
        let start = if index == 0 {
            0
        } else {
            self.ends[index - 1] as usize
        };
        &self.data[start..end]
    }

    #[inline]
    fn contains_hash(&self, hash: u64, value: &str, required: u8) -> bool {
        let slots = &self.slots;
        if slots.is_empty() {
            return false;
        }
        let mixed = mix_hash(hash);
        let fingerprint = (mixed >> 56) as u8;
        let mask = slots.len() - 1;
        let mut slot = (mixed as usize) & mask;
        loop {
            let entry = slots[slot];
            if entry == 0 {
                return false;
            }
            let index = (entry - 1) as usize;
            if self.fingerprints[index] == fingerprint && self.pattern(index) == value {
                return self.kinds[index] & required != 0;
            }
            slot = (slot + 1) & mask;
        }
    }

    fn insert(&mut self, value: &str, kind: u8) {
        if self.slots.is_empty() {
            self.slots = vec![0; 8];
        }
        let hash = suffix_hash(value, self.mul);
        let mixed = mix_hash(hash);
        let fingerprint = (mixed >> 56) as u8;
        let mask = self.slots.len() - 1;
        let mut slot = (mixed as usize) & mask;
        loop {
            let entry = self.slots[slot];
            if entry == 0 {
                break;
            }
            let index = (entry - 1) as usize;
            if self.fingerprints[index] == fingerprint && self.pattern(index) == value {
                self.kinds[index] |= kind;
                return;
            }
            slot = (slot + 1) & mask;
        }
        if (self.ends.len() + 1) * 10 > self.slots.len() * 7 {
            self.rehash(self.slots.len() * 2);
            let mask = self.slots.len() - 1;
            slot = (mixed as usize) & mask;
            while self.slots[slot] != 0 {
                slot = (slot + 1) & mask;
            }
        }
        self.data.push_str(value);
        debug_assert!(self.data.len() <= u32::MAX as usize);
        self.ends.push(self.data.len() as u32);
        self.fingerprints.push(fingerprint);
        self.kinds.push(kind);
        self.slots[slot] = self.ends.len() as u32;
    }

    fn rehash(&mut self, capacity: usize) {
        let mut slots = vec![0; capacity];
        let mask = capacity - 1;
        for index in 0..self.ends.len() {
            let hash = mix_hash(suffix_hash(self.pattern(index), self.mul));
            let mut slot = (hash as usize) & mask;
            while slots[slot] != 0 {
                slot = (slot + 1) & mask;
            }
            slots[slot] = (index + 1) as u32;
        }
        self.slots = slots;
    }
}

/// Substring patterns with a first-byte filter so misses scan the input once
/// and hits probe only patterns that can start at the current byte.
#[derive(Clone, Debug, Default)]
struct SubstrMatcher {
    patterns: Vec<String>,
    first: [u64; 4],
}

impl SubstrMatcher {
    fn insert(&mut self, pattern: &str) {
        if self.patterns.iter().any(|existing| existing == pattern) {
            return;
        }
        let first = pattern.as_bytes()[0];
        self.first[(first >> 6) as usize] |= 1u64 << (first & 63);
        self.patterns.push(pattern.to_owned());
    }

    #[inline]
    fn is_match(&self, value: &str) -> bool {
        if self.patterns.is_empty() {
            return false;
        }
        let bytes = value.as_bytes();
        for (index, &byte) in bytes.iter().enumerate() {
            if self.first[(byte >> 6) as usize] & (1u64 << (byte & 63)) == 0 {
                continue;
            }
            for pattern in &self.patterns {
                let needle = pattern.as_bytes();
                if needle[0] == byte && bytes[index..].starts_with(needle) {
                    return true;
                }
            }
        }
        false
    }
}

/// Incremental GeoSite matcher construction shared by owned-domain and
/// streaming protobuf loaders.
pub(crate) struct SiteBuilder {
    domains: DomainIndex,
    substrings: SubstrMatcher,
    regexes: Vec<String>,
    regex_indices: Vec<usize>,
    attributed: Vec<SiteEntry>,
    pub(crate) index: usize,
}

impl SiteBuilder {
    pub(crate) fn new() -> Self {
        let mul = random_multiplier();
        Self {
            domains: DomainIndex::with_multiplier(mul),
            substrings: SubstrMatcher::default(),
            regexes: Vec::new(),
            regex_indices: Vec::new(),
            attributed: Vec::new(),
            index: 0,
        }
    }

    pub(crate) fn push(
        &mut self,
        kind: Type,
        pattern: &str,
        attributes: Vec<String>,
    ) -> Result<(), MatcherError> {
        let index = self.index;
        self.index += 1;
        let valid = match kind {
            Type::Regex => !pattern.is_empty(),
            Type::Substr => !pattern.is_empty() && pattern.bytes().all(is_name_byte),
            Type::Domain | Type::Full => is_domain(pattern),
        };
        if !valid {
            return Err(MatcherError::DomainPattern {
                index,
                pattern: pattern.to_owned(),
            });
        }
        let lowered = if kind != Type::Regex && pattern.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(pattern.to_ascii_lowercase())
        } else {
            Cow::Borrowed(pattern)
        };
        let pattern = lowered.as_ref();
        // Only attributed patterns can appear in a filtered view. Move
        // other patterns directly into the indexes instead of keeping a
        // second copy of their strings and entry metadata.
        if !attributes.is_empty() {
            self.attributed.push(SiteEntry {
                kind,
                pattern: pattern.to_owned(),
                attributes,
            });
        }
        match kind {
            Type::Regex => {
                if let Err(error) = regex_syntax::ParserBuilder::new()
                    .utf8(true)
                    .build()
                    .parse(pattern)
                {
                    return Err(MatcherError::Regex {
                        index,
                        source: regex::Error::Syntax(error.to_string()),
                    });
                }
                self.regexes.push(pattern.to_owned());
                self.regex_indices.push(index);
            }
            Type::Substr => self.substrings.insert(pattern),
            Type::Domain => self.domains.insert(pattern, DOMAIN_KIND),
            Type::Full => self.domains.insert(pattern, FULL_KIND),
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<GeoSiteMatcher, MatcherError> {
        let regexes = match self.regexes.len() {
            0 => SiteRegexes::None,
            1 => SiteRegexes::List(Vec::from([Regex::new(&self.regexes[0]).map_err(
                |source| MatcherError::Regex {
                    index: self.regex_indices[0],
                    source,
                },
            )?])),
            _ => match RegexSet::new(&self.regexes) {
                Ok(set) => SiteRegexes::Set(set),
                Err(_) => {
                    // A combined set can exceed its size heuristic where the
                    // individual expressions are valid; preserve per-pattern
                    // diagnostics and fall back to separate matchers.
                    let mut regexes = Vec::with_capacity(self.regexes.len());
                    for (pattern, &index) in self.regexes.iter().zip(&self.regex_indices) {
                        regexes.push(
                            Regex::new(pattern)
                                .map_err(|source| MatcherError::Regex { index, source })?,
                        );
                    }
                    SiteRegexes::List(regexes)
                }
            },
        };
        Ok(GeoSiteMatcher {
            live: None,
            domains: self.domains,
            substrings: self.substrings,
            regexes,
            attributed: self.attributed,
        })
    }
}

#[derive(Clone, Debug, Default)]
enum SiteRegexes {
    #[default]
    None,
    Set(RegexSet),
    List(Vec<Regex>),
}

impl SiteRegexes {
    fn is_match(&self, value: &str) -> bool {
        match self {
            Self::None => false,
            Self::Set(set) => set.is_match(value),
            Self::List(regexes) => regexes.iter().any(|regex| regex.is_match(value)),
        }
    }
}

/// Membership in a union of domain patterns. Attribute-filtered views are
/// built with [`Self::filtered`] for `geosite:code@attr1@attr2` rules.
#[derive(Clone, Debug, Default)]
pub struct GeoSiteMatcher {
    pub(super) live: Option<crate::registry::LiveSite>,
    domains: DomainIndex,
    substrings: SubstrMatcher,
    regexes: SiteRegexes,
    attributed: Vec<SiteEntry>,
}

impl GeoSiteMatcher {
    /// Compile raw domain entries. Regex syntax is preserved and only the
    /// queried name is lowercased, as in the Go router.
    pub fn new(domains: impl IntoIterator<Item = Domain>) -> Result<Self, MatcherError> {
        let mut builder = SiteBuilder::new();
        for domain in domains {
            let kind = Type::try_from(domain.r#type).map_err(|_| MatcherError::DomainType {
                index: builder.index,
                kind: domain.r#type,
            })?;
            let attributes = domain
                .attribute
                .into_iter()
                .map(|attribute| attribute.key)
                .collect();
            builder.push(kind, &domain.value, attributes)?;
        }
        builder.finish()
    }

    /// Build a matcher containing only domains that carry every
    /// `@`-separated attribute in `attrs`, matching Go
    /// `geodat_loader.newSiteDecoder` (attributes are ANDed).
    pub fn filtered(&self, attrs: &str) -> Result<Self, MatcherError> {
        if let Some(live) = &self.live {
            return live.filtered(attrs);
        }
        if attrs.is_empty() {
            return Ok(self.clone());
        }
        let wanted: Vec<&str> = attrs.split('@').collect();
        let mut builder = SiteBuilder::new();
        for entry in &self.attributed {
            if wanted
                .iter()
                .all(|want| entry.attributes.iter().any(|attribute| attribute == want))
            {
                builder.push(entry.kind, &entry.pattern, entry.attributes.clone())?;
            }
        }
        builder.finish()
    }

    /// Match an ASCII DNS name with case folding. A final dot is significant;
    /// pass internationalized names as ASCII (Punycode).
    #[inline]
    pub fn contains(&self, domain: &str) -> bool {
        self.contains_with_inversion(domain, false)
    }

    /// Optionally invert membership, without matching invalid or empty names.
    #[inline]
    pub fn contains_with_inversion(&self, domain: &str, invert: bool) -> bool {
        if let Some(live) = &self.live {
            return live.current().contains_with_inversion(domain, invert);
        }
        match validate_domain(domain) {
            DomainClass::Invalid => false,
            DomainClass::Lowercase => self.matches_lowercase(domain) != invert,
            DomainClass::Uppercase => {
                let lowered = domain.to_ascii_lowercase();
                self.matches_lowercase(&lowered) != invert
            }
        }
    }

    #[inline]
    fn matches_lowercase(&self, domain: &str) -> bool {
        if !self.domains.is_empty() {
            let domains = &self.domains;
            let bytes = domain.as_bytes();
            let mul = domains.mul;
            let mut hash = 0u64;
            for index in (0..bytes.len()).rev() {
                let byte = bytes[index];
                if byte == b'.'
                    && index + 1 < bytes.len()
                    && domains.contains_hash(hash, &domain[index + 1..], DOMAIN_KIND)
                {
                    return true;
                }
                hash = hash.wrapping_mul(mul).wrapping_add(u64::from(byte));
            }
            if domains.contains_hash(hash, domain, DOMAIN_KIND | FULL_KIND) {
                return true;
            }
        }
        self.substrings.is_match(domain) || self.regexes.is_match(domain)
    }
}

/// Byte classes for one-pass domain validation: 0 = invalid, 1 = ordinary
/// name byte, 2 = ASCII uppercase letter, 4 = label separator.
static DOMAIN_CLASS: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut byte = 0usize;
    while byte < 256 {
        let value = byte as u8;
        table[byte] = if value == b'.' {
            4
        } else if value == b'-'
            || value == b'_'
            || value.is_ascii_digit()
            || value.is_ascii_lowercase()
        {
            1
        } else if value.is_ascii_uppercase() {
            3
        } else {
            0
        };
        byte += 1;
    }
    table
};

enum DomainClass {
    Invalid,
    Lowercase,
    Uppercase,
}

#[inline]
fn validate_domain(domain: &str) -> DomainClass {
    let bytes = domain.as_bytes();
    if bytes.is_empty() {
        return DomainClass::Invalid;
    }
    let validation_end = if bytes[bytes.len() - 1] == b'.' {
        bytes.len() - 1
    } else {
        bytes.len()
    };
    if validation_end == 0 || validation_end > 253 {
        return DomainClass::Invalid;
    }
    let mut label_len = 0usize;
    let mut uppercase = false;
    for &byte in &bytes[..validation_end] {
        let class = DOMAIN_CLASS[byte as usize];
        if class == 0 {
            return DomainClass::Invalid;
        }
        if class == 4 {
            if label_len == 0 || label_len > 63 {
                return DomainClass::Invalid;
            }
            label_len = 0;
        } else {
            if class == 3 {
                uppercase = true;
            }
            label_len += 1;
        }
    }
    if label_len == 0 || label_len > 63 {
        return DomainClass::Invalid;
    }
    if uppercase {
        DomainClass::Uppercase
    } else {
        DomainClass::Lowercase
    }
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
}

fn is_domain(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    name.len() <= 253
        && name.bytes().all(is_name_byte)
        && name.split('.').all(|label| (1..=63).contains(&label.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Attribute;

    fn domain(value: &str, attrs: &[&str]) -> Domain {
        Domain {
            r#type: Type::Domain as i32,
            value: value.into(),
            attribute: attrs
                .iter()
                .map(|key| Attribute {
                    key: (*key).into(),
                    typed_value: None,
                })
                .collect(),
        }
    }

    #[test]
    fn attributes_are_anded_and_preserve_base_matcher() {
        let base = GeoSiteMatcher::new(vec![
            domain("attrs.example", &["ads", "cn"]),
            domain("cn.example", &["cn"]),
            domain("plain.example", &[]),
        ])
        .unwrap();
        for name in ["attrs.example", "cn.example", "plain.example"] {
            assert!(base.contains(name));
        }

        let ads_cn = base.filtered("ads@cn").unwrap();
        assert!(ads_cn.contains("attrs.example"));
        assert!(!ads_cn.contains("cn.example"));
        assert!(!ads_cn.contains("plain.example"));

        let cn = base.filtered("cn").unwrap();
        assert!(cn.contains("cn.example"));
        assert!(!cn.contains("plain.example"));

        let none = base.filtered("missing").unwrap();
        assert!(!none.contains("attrs.example"));
        let empty = base.filtered("").unwrap();
        assert!(empty.contains("plain.example"));
        assert!(empty.filtered("ads@cn").unwrap().contains("attrs.example"));
    }

    #[test]
    fn filtering_preserves_distinct_attributes_on_duplicate_patterns() {
        let base = GeoSiteMatcher::new([
            domain("example.test", &[]),
            domain("example.test", &["first"]),
            domain("example.test", &["second"]),
        ])
        .unwrap();
        assert!(base.contains("www.example.test"));
        assert!(base.filtered("first").unwrap().contains("www.example.test"));
        assert!(
            base.filtered("second")
                .unwrap()
                .contains("www.example.test")
        );
        assert!(
            !base
                .filtered("first@second")
                .unwrap()
                .contains("www.example.test")
        );
    }
}
