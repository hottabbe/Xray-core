use std::collections::HashSet;

use regex::Regex;

use crate::{Domain, MatcherError, domain::Type, normalize_ascii};

#[derive(Clone, Debug)]
struct SiteEntry {
    kind: Type,
    pattern: String,
    attributes: Vec<String>,
}

/// Membership in a union of domain patterns. Attribute-filtered views are
/// built with [`Self::filtered`] for `geosite:code@attr1@attr2` rules.
#[derive(Debug, Default)]
pub struct GeoSiteMatcher {
    pub(super) live: Option<crate::registry::LiveSite>,
    full: HashSet<String>,
    suffixes: HashSet<String>,
    substrings: Vec<String>,
    regexes: Vec<Regex>,
    entries: Vec<SiteEntry>,
}

impl GeoSiteMatcher {
    /// Compile raw domain entries. Regex syntax is preserved and only the
    /// queried name is lowercased, as in the Go router.
    pub fn new(domains: impl IntoIterator<Item = Domain>) -> Result<Self, MatcherError> {
        let mut entries = Vec::new();
        for (index, domain) in domains.into_iter().enumerate() {
            let kind = Type::try_from(domain.r#type).map_err(|_| MatcherError::DomainType {
                index,
                kind: domain.r#type,
            })?;
            let mut pattern = domain.value;
            let valid = match kind {
                Type::Regex => !pattern.is_empty(),
                Type::Substr => !pattern.is_empty() && pattern.bytes().all(is_name_byte),
                Type::Domain | Type::Full => is_domain(&pattern),
            };
            if !valid {
                return Err(MatcherError::DomainPattern { index, pattern });
            }
            if kind != Type::Regex {
                pattern.make_ascii_lowercase();
            }
            entries.push(SiteEntry {
                kind,
                pattern,
                attributes: domain
                    .attribute
                    .into_iter()
                    .map(|attribute| attribute.key)
                    .collect(),
            });
        }
        Self::build(entries)
    }

    /// Build a matcher containing only domains that carry every
    /// `@`-separated attribute in `attrs`, matching Go
    /// `geodat_loader.newSiteDecoder` (attributes are ANDed).
    pub fn filtered(&self, attrs: &str) -> Result<Self, MatcherError> {
        if let Some(live) = &self.live {
            return live.filtered(attrs);
        }
        if attrs.is_empty() {
            return Self::build(self.entries.clone());
        }
        let wanted: Vec<&str> = attrs.split('@').collect();
        let entries = self
            .entries
            .iter()
            .filter(|entry| {
                wanted
                    .iter()
                    .all(|want| entry.attributes.iter().any(|attribute| attribute == want))
            })
            .cloned()
            .collect();
        Self::build(entries)
    }

    fn build(entries: Vec<SiteEntry>) -> Result<Self, MatcherError> {
        let mut matcher = Self {
            live: None,
            full: HashSet::new(),
            suffixes: HashSet::new(),
            substrings: Vec::new(),
            regexes: Vec::new(),
            entries,
        };
        for (index, entry) in matcher.entries.iter().enumerate() {
            match entry.kind {
                Type::Regex => {
                    let regex = Regex::new(&entry.pattern)
                        .map_err(|source| MatcherError::Regex { index, source })?;
                    matcher.regexes.push(regex);
                }
                Type::Substr => matcher.substrings.push(entry.pattern.clone()),
                Type::Domain => {
                    matcher.suffixes.insert(entry.pattern.clone());
                }
                Type::Full => {
                    matcher.full.insert(entry.pattern.clone());
                }
            }
        }
        Ok(matcher)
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
            || self.regexes.iter().any(|pattern| pattern.is_match(domain));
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
    }
}
