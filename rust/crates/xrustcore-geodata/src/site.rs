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
    mul2: u64,
}

impl Default for DomainIndex {
    fn default() -> Self {
        Self::with_capacity(random_multiplier(), 0)
    }
}

impl DomainIndex {
    fn with_capacity(mul: u64, hint: usize) -> Self {
        let mut ends = Vec::new();
        let mut fingerprints = Vec::new();
        let mut kinds = Vec::new();
        let mut data = String::new();
        let mut slots = Vec::new();
        if hint > 0 {
            ends.reserve(hint);
            fingerprints.reserve(hint);
            kinds.reserve(hint);
            data.reserve(hint.saturating_mul(12));
            let needed = hint.saturating_mul(10) / 7 + 1;
            slots = vec![0u32; needed.next_power_of_two().max(8)];
        }
        Self {
            data,
            ends,
            fingerprints,
            kinds,
            slots,
            mul,
            mul2: mul.wrapping_mul(mul),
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
        Self::with_hint(0)
    }

    pub(crate) fn with_hint(hint: usize) -> Self {
        let mul = random_multiplier();
        Self {
            domains: DomainIndex::with_capacity(mul, hint),
            substrings: SubstrMatcher::default(),
            regexes: Vec::new(),
            regex_indices: Vec::new(),
            attributed: Vec::new(),
            index: 0,
        }
    }

    pub(crate) fn check_pending_regexes(&self) -> Result<(), MatcherError> {
        for (pattern, &index) in self.regexes.iter().zip(&self.regex_indices) {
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
        }
        Ok(())
    }

    pub(crate) fn push(
        &mut self,
        kind: Type,
        pattern: &str,
        attributes: Vec<String>,
    ) -> Result<(), MatcherError> {
        let index = self.index;
        self.index += 1;
        let mut lowered_domain = None;
        let valid = match kind {
            Type::Regex => !pattern.is_empty(),
            Type::Substr => !pattern.is_empty() && pattern.bytes().all(is_name_byte),
            Type::Domain | Type::Full => match validate_domain(pattern) {
                DomainClass::Invalid => false,
                DomainClass::Lowercase => true,
                DomainClass::Uppercase => {
                    lowered_domain = Some(pattern.to_ascii_lowercase());
                    true
                }
            },
        };
        if !valid {
            self.check_pending_regexes()?;
            return Err(MatcherError::DomainPattern {
                index,
                pattern: pattern.to_owned(),
            });
        }
        let lowered = if let Some(lowered) = lowered_domain {
            Cow::Owned(lowered)
        } else if kind != Type::Regex && pattern.bytes().any(|b| b.is_ascii_uppercase()) {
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
                    // Validate syntax per pattern first to preserve the
                    // original domain-index error order, then compile each
                    // pattern to distinguish an aggregate-size failure (which
                    // falls back to separate matchers) from a real error.
                    self.check_pending_regexes()?;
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
            let kind = match Type::try_from(domain.r#type) {
                Ok(kind) => kind,
                Err(_) => {
                    builder.check_pending_regexes()?;
                    return Err(MatcherError::DomainType {
                        index: builder.index,
                        kind: domain.r#type,
                    });
                }
            };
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
            let mul2 = domains.mul2;
            let mut hash = 0u64;
            let mut index = bytes.len();
            while index >= 2 {
                let i = index - 1;
                let (right, left) = (bytes[i], bytes[i - 1]);
                if right != b'.' && left != b'.' {
                    hash = hash
                        .wrapping_mul(mul2)
                        .wrapping_add(u64::from(right).wrapping_mul(mul))
                        .wrapping_add(u64::from(left));
                    index -= 2;
                    continue;
                }
                if right == b'.'
                    && i + 1 < bytes.len()
                    && domains.contains_hash(hash, &domain[i + 1..], DOMAIN_KIND)
                {
                    return true;
                }
                hash = hash.wrapping_mul(mul).wrapping_add(u64::from(right));
                index -= 1;
            }
            if index == 1 {
                let byte = bytes[0];
                if byte == b'.'
                    && bytes.len() > 1
                    && domains.contains_hash(hash, &domain[1..], DOMAIN_KIND)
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DomainClass {
    Invalid,
    Lowercase,
    Uppercase,
}

/// Byte flags for branchless validation: 1 = invalid, 2 = ASCII uppercase.
static DOMAIN_FLAGS: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut byte = 0usize;
    while byte < 256 {
        let value = byte as u8;
        table[byte] = if value.is_ascii_uppercase() {
            2
        } else if value.is_ascii_lowercase()
            || value.is_ascii_digit()
            || value == b'-'
            || value == b'_'
            || value == b'.'
        {
            0
        } else {
            1
        };
        byte += 1;
    }
    table
};

#[inline]
fn validate_domain(domain: &str) -> DomainClass {
    let trimmed = domain.strip_suffix('.').unwrap_or(domain);
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || bytes.len() > 253 {
        return DomainClass::Invalid;
    }
    let mut flags = 0u8;
    for &byte in bytes {
        flags |= DOMAIN_FLAGS[byte as usize];
    }
    if flags & 1 != 0 {
        return DomainClass::Invalid;
    }
    const HIGH: u64 = 0x8080_8080_8080_8080;
    const ONES: u64 = 0x0101_0101_0101_0101;
    #[inline]
    fn dot_mask(word: u64) -> u64 {
        !((word ^ ONES.wrapping_mul(u64::from(b'.'))).wrapping_add(ONES.wrapping_mul(0x7f))) & HIGH
    }
    let mut label_len = 0usize;
    let mut bad = 0u8;
    let (chunks, tail) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        let mut dots = dot_mask(word);
        if dots == 0 {
            label_len += 8;
            continue;
        }
        let mut start = 0usize;
        while dots != 0 {
            let j = (dots.trailing_zeros() / 8) as usize;
            let len = label_len + (j - start);
            bad |= u8::from(len == 0 || len > 63);
            label_len = 0;
            start = j + 1;
            dots &= dots - 1;
        }
        label_len = 8 - start;
    }
    for &byte in tail {
        if byte == b'.' {
            bad |= u8::from(label_len == 0 || label_len > 63);
            label_len = 0;
        } else {
            label_len += 1;
        }
    }
    bad |= u8::from(label_len == 0 || label_len > 63);
    if bad != 0 {
        return DomainClass::Invalid;
    }
    if flags & 2 != 0 {
        DomainClass::Uppercase
    } else {
        DomainClass::Lowercase
    }
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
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

    #[derive(Default)]
    struct RefMatcher {
        patterns: Vec<(Type, String, Option<Regex>)>,
    }

    impl RefMatcher {
        fn push(&mut self, kind: Type, value: &str) {
            let regex = if kind == Type::Regex {
                Some(Regex::new(value).unwrap())
            } else {
                None
            };
            self.patterns
                .push((kind, value.to_ascii_lowercase(), regex));
        }

        fn contains(&self, query: &str) -> bool {
            if ref_validate(query) == DomainClass::Invalid {
                return false;
            }
            let lowered = query.to_ascii_lowercase();
            self.patterns
                .iter()
                .any(|(kind, pattern, regex)| match kind {
                    Type::Full => lowered == *pattern,
                    Type::Domain => {
                        lowered == *pattern
                            || lowered
                                .match_indices('.')
                                .any(|(dot, _)| &lowered[dot + 1..] == pattern)
                    }
                    Type::Substr => lowered.contains(pattern),
                    Type::Regex => regex.as_ref().unwrap().is_match(&lowered),
                })
        }
    }

    fn ref_validate(domain: &str) -> DomainClass {
        let trimmed = domain.strip_suffix('.').unwrap_or(domain);
        if trimmed.is_empty() || trimmed.len() > 253 {
            return DomainClass::Invalid;
        }
        if !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return DomainClass::Invalid;
        }
        if !trimmed
            .split('.')
            .all(|label| (1..=63).contains(&label.len()))
        {
            return DomainClass::Invalid;
        }
        if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            DomainClass::Uppercase
        } else {
            DomainClass::Lowercase
        }
    }

    #[test]
    fn validation_and_paired_lookup_match_reference() {
        let mut cases: Vec<String> = vec![
            String::new(),
            ".".into(),
            "..".into(),
            "a".into(),
            "a.".into(),
            "a..".into(),
            ".a".into(),
            "a..b".into(),
            "A.B".into(),
            "bücher.example".into(),
            "invalid name.test".into(),
            "a/b".into(),
            "a_b-c.example".into(),
            "xyz.abc".into(),
            "a.b.c.d.e.f".into(),
        ];
        for len in [7usize, 8, 9, 15, 16, 17, 63, 64, 65, 253, 254] {
            if len <= 63 {
                cases.push("a".repeat(len));
            }
            let label = "a".repeat(len.min(63));
            let mut name = label;
            let mut remaining = len.saturating_sub(name.len());
            while remaining > 1 {
                let take = (remaining - 1).min(63);
                name.push('.');
                name.push_str(&"b".repeat(take));
                remaining -= take + 1;
            }
            cases.push(name);
        }
        for pos in [0usize, 1, 7, 8, 15, 16, 63, 64] {
            let mut bytes = "abcdefghijklmnop".repeat(4).into_bytes();
            if pos < bytes.len() {
                bytes[pos] = b'.';
            }
            cases.push(String::from_utf8(bytes).unwrap());
        }
        let alphabet = b"abz09-_.AZ/ :@";
        let mut state = 0x1234_5678u32;
        for len in 0..300usize {
            let mut s = String::new();
            for _ in 0..len {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                s.push(alphabet[(state as usize) % alphabet.len()] as char);
            }
            cases.push(s);
        }
        for case in &cases {
            assert_eq!(
                validate_domain(case),
                ref_validate(case),
                "validation mismatch for {case:?}"
            );
        }

        let mut patterns = RefMatcher::default();
        let mut domains = Vec::new();
        let specs: Vec<(Type, String)> = vec![
            (Type::Domain, "example.com".into()),
            (Type::Domain, "a.b".into()),
            (Type::Domain, "trailing.test.".into()),
            (Type::Domain, "A.B".into()),
            (Type::Full, "exact.example".into()),
            (Type::Full, "abc".into()),
            (Type::Substr, "needle".into()),
            (Type::Regex, r"^rx[0-9]+\.test$".into()),
        ];
        for (kind, value) in &specs {
            patterns.push(*kind, value);
            domains.push(Domain {
                r#type: *kind as i32,
                value: value.clone(),
                attribute: vec![],
            });
        }
        let matcher = GeoSiteMatcher::new(domains).unwrap();
        let queries = [
            "example.com",
            "www.example.com",
            "x.a.b",
            "child.trailing.test.",
            "trailing.test",
            "A.B",
            "EXACT.EXAMPLE",
            "abc",
            "abcd",
            "pre.needle.post",
            "rx42.test",
            "bad domain.example.com",
            ".example.com",
            "example.com..",
            "www.example.com.",
            "bücher.example.com",
            "EXAMPLE.COM",
            "a..b",
        ];
        for query in queries {
            assert_eq!(
                matcher.contains(query),
                patterns.contains(query),
                "lookup mismatch for {query:?}"
            );
        }
        let mut state = 0x9e37_79b9u32;
        for _ in 0..2000 {
            let mut query = String::new();
            let len = (state as usize % 40) + 1;
            for _ in 0..len {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                let allowed = b"abcxyz019-_.AZ";
                query.push(allowed[(state as usize) % allowed.len()] as char);
            }
            assert_eq!(
                matcher.contains(&query),
                patterns.contains(&query),
                "lookup mismatch for {query:?}"
            );
        }
        assert_eq!(validate_domain(&"a".repeat(64)), DomainClass::Invalid);
        assert_eq!(validate_domain(&"A".repeat(63)), DomainClass::Uppercase);
        assert_eq!(validate_domain(&"a.".repeat(5)), DomainClass::Lowercase);
        assert_eq!(validate_domain("a.."), DomainClass::Invalid);
    }

    #[test]
    fn deferred_regex_validation_preserves_error_order() {
        let regex = |value: &str| Domain {
            r#type: Type::Regex as i32,
            value: value.into(),
            attribute: vec![],
        };
        let domain = |value: &str| Domain {
            r#type: Type::Domain as i32,
            value: value.into(),
            attribute: vec![],
        };
        let error = GeoSiteMatcher::new([regex("["), domain("bad domain")]).unwrap_err();
        assert!(
            matches!(error, MatcherError::Regex { index: 0, .. }),
            "{error:?}"
        );
        let error = GeoSiteMatcher::new([domain("bad domain"), regex("[")]).unwrap_err();
        assert!(
            matches!(error, MatcherError::DomainPattern { index: 0, .. }),
            "{error:?}"
        );
        let error = GeoSiteMatcher::new([
            regex("["),
            Domain {
                r#type: 99,
                value: "ok".into(),
                attribute: vec![],
            },
        ])
        .unwrap_err();
        assert!(
            matches!(error, MatcherError::Regex { index: 0, .. }),
            "{error:?}"
        );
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
