use std::collections::HashSet;

use regex::Regex;

use crate::{Domain, MatcherError, domain::Type, normalize_ascii};

/// Membership in a union of domain patterns, ignoring GeoSite attributes.
#[derive(Debug)]
pub struct GeoSiteMatcher {
    full: HashSet<String>,
    suffixes: HashSet<String>,
    substrings: Vec<String>,
    regexes: Vec<Regex>,
}

impl GeoSiteMatcher {
    /// Compile raw domain entries. Regex syntax is preserved and only the
    /// queried name is lowercased, as in the Go router.
    pub fn new(domains: impl IntoIterator<Item = Domain>) -> Result<Self, MatcherError> {
        let mut matcher = Self {
            full: HashSet::new(),
            suffixes: HashSet::new(),
            substrings: Vec::new(),
            regexes: Vec::new(),
        };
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
            match kind {
                Type::Regex => {
                    let regex = Regex::new(&pattern)
                        .map_err(|source| MatcherError::Regex { index, source })?;
                    matcher.regexes.push(regex);
                }
                Type::Substr => matcher.substrings.push(pattern),
                Type::Domain => {
                    matcher.suffixes.insert(pattern);
                }
                Type::Full => {
                    matcher.full.insert(pattern);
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
