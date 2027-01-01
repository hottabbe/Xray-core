use std::{borrow::Cow, collections::hash_map::RandomState, hash::BuildHasher};

use regex::{Regex, RegexSet};

use crate::{Domain, MatcherError, domain::Type, normalize_ascii};

#[derive(Clone, Debug)]
struct SiteEntry {
    kind: Type,
    pattern: String,
    attributes: Vec<String>,
}

/// Compact string set: one contiguous byte arena plus a small open-addressed
/// index table. Avoids one heap allocation and String header per pattern.
#[derive(Clone, Debug)]
pub(crate) struct DomainSet {
    data: String,
    ends: Vec<u32>,
    slots: Vec<u32>,
    seed: u64,
}

impl Default for DomainSet {
    fn default() -> Self {
        // One random seed per set prevents deterministic collision attacks.
        let seed = RandomState::new().hash_one(0u64);
        Self {
            data: String::new(),
            ends: Vec::new(),
            slots: Vec::new(),
            seed,
        }
    }
}

impl DomainSet {
    fn pattern(&self, index: usize) -> &str {
        let end = self.ends[index] as usize;
        let start = if index == 0 {
            0
        } else {
            self.ends[index - 1] as usize
        };
        &self.data[start..end]
    }

    fn hash(&self, value: &[u8]) -> u64 {
        let mut hash = self
            .seed
            .wrapping_add((value.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let (chunks, remainder) = value.as_chunks::<8>();
        for chunk in chunks {
            let word = u64::from_le_bytes(*chunk);
            hash ^= word;
            hash = hash.wrapping_mul(0x517c_c1b7_2722_0a95);
            hash ^= hash >> 32;
        }
        for &byte in remainder {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash ^= hash >> 33;
        hash = hash.wrapping_mul(0xff51_afd7_ed55_8ccd);
        hash ^ (hash >> 33)
    }

    fn contains(&self, value: &str) -> bool {
        let slots = &self.slots;
        if slots.is_empty() {
            return false;
        }
        let mask = slots.len() - 1;
        let mut slot = (self.hash(value.as_bytes()) as usize) & mask;
        loop {
            let entry = slots[slot];
            if entry == 0 {
                return false;
            }
            if self.pattern((entry - 1) as usize) == value {
                return true;
            }
            slot = (slot + 1) & mask;
        }
    }

    fn insert(&mut self, value: &str) {
        if self.slots.is_empty() {
            self.slots = vec![0; 8];
        }
        let hash = self.hash(value.as_bytes());
        let mask = self.slots.len() - 1;
        let mut slot = (hash as usize) & mask;
        loop {
            let entry = self.slots[slot];
            if entry == 0 {
                break;
            }
            if self.pattern((entry - 1) as usize) == value {
                return;
            }
            slot = (slot + 1) & mask;
        }
        if (self.ends.len() + 1) * 10 > self.slots.len() * 7 {
            self.rehash(self.slots.len() * 2);
            let mask = self.slots.len() - 1;
            slot = (hash as usize) & mask;
            while self.slots[slot] != 0 {
                slot = (slot + 1) & mask;
            }
        }
        self.data.push_str(value);
        debug_assert!(self.data.len() <= u32::MAX as usize);
        self.ends.push(self.data.len() as u32);
        self.slots[slot] = self.ends.len() as u32;
    }

    fn rehash(&mut self, capacity: usize) {
        let mut slots = vec![0; capacity];
        let mask = capacity - 1;
        for index in 0..self.ends.len() {
            let mut slot = (self.hash(self.pattern(index).as_bytes()) as usize) & mask;
            while slots[slot] != 0 {
                slot = (slot + 1) & mask;
            }
            slots[slot] = (index + 1) as u32;
        }
        self.slots = slots;
    }
}

/// Incremental GeoSite matcher construction shared by owned-domain and
/// streaming protobuf loaders.
pub(crate) struct SiteBuilder {
    full: DomainSet,
    suffixes: DomainSet,
    substrings: Vec<String>,
    regexes: Vec<String>,
    regex_indices: Vec<usize>,
    attributed: Vec<SiteEntry>,
    pub(crate) index: usize,
}

impl SiteBuilder {
    pub(crate) fn new() -> Self {
        Self {
            full: DomainSet::default(),
            suffixes: DomainSet::default(),
            substrings: Vec::new(),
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
            Type::Substr => self.substrings.push(pattern.to_owned()),
            Type::Domain => self.suffixes.insert(pattern),
            Type::Full => self.full.insert(pattern),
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
            full: self.full,
            suffixes: self.suffixes,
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
    full: DomainSet,
    suffixes: DomainSet,
    substrings: Vec<String>,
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
    pub fn contains(&self, domain: &str) -> bool {
        self.contains_with_inversion(domain, false)
    }

    /// Optionally invert membership, without matching invalid or empty names.
    pub fn contains_with_inversion(&self, domain: &str, invert: bool) -> bool {
        if let Some(live) = &self.live {
            return live.current().contains_with_inversion(domain, invert);
        }
        if !is_domain(domain) {
            return false;
        }
        let domain = normalize_ascii(domain);
        let domain = domain.as_ref();
        let matched = self.full.contains(domain)
            || self.suffixes.contains(domain)
            || domain
                .match_indices('.')
                .any(|(dot, _)| self.suffixes.contains(&domain[dot + 1..]))
            || self
                .substrings
                .iter()
                .any(|pattern| domain.contains(pattern))
            || self.regexes.is_match(domain);
        matched != invert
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
