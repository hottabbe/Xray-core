use std::{
    borrow::Cow, cell::OnceCell, collections::hash_map::RandomState, hash::BuildHasher, sync::Arc,
};

use regex::Regex;
use regex_automata::{MatchKind, meta::Regex as RegexSet, nfa::thompson::WhichCaptures};
use regex_syntax::hir::{Class, ClassUnicode, ClassUnicodeRange, Hir, HirKind};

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
    let bytes = value.as_bytes();
    let mut hash = bytes.len() as u64;
    // Overlapping head/tail loads cover short names without a byte loop.
    // Include the length and all intervening words for longer names.
    if let (Some(head), Some(last)) = (bytes.first_chunk::<8>(), bytes.last_chunk::<8>()) {
        hash = hash
            .wrapping_mul(mul)
            .wrapping_add(u64::from_le_bytes(*head));
        if bytes.len() > 16 {
            // The final word covers any remainder and the last byte.
            for word in bytes[8..bytes.len() - 1].as_chunks::<8>().0 {
                hash = hash
                    .wrapping_mul(mul)
                    .wrapping_add(u64::from_le_bytes(*word));
            }
        }
        hash = hash
            .wrapping_mul(mul)
            .wrapping_add(u64::from_le_bytes(*last));
    } else if let (Some(head), Some(last)) = (bytes.first_chunk::<4>(), bytes.last_chunk::<4>()) {
        let pair =
            u64::from(u32::from_le_bytes(*head)) << 32 | u64::from(u32::from_le_bytes(*last));
        hash = hash.wrapping_mul(mul).wrapping_add(pair);
    } else {
        for &byte in bytes {
            hash = (hash << 8) | u64::from(byte);
        }
    }
    hash.wrapping_mul(mul)
}

const DOMAIN_KIND: u8 = 1;
const FULL_KIND: u8 = 2;

/// Compact index of Domain (label suffix) and Full (exact) patterns using a
/// keyed word hash. One contiguous byte arena plus a small open-addressed
/// index avoids a heap allocation and String header per pattern. A length
/// bitmap rejects impossible suffixes before hashing or probing the table.
#[derive(Clone, Debug)]
pub(crate) struct DomainIndex {
    data: String,
    ends: Vec<u32>,
    fingerprints: Vec<u8>,
    kinds: Vec<u8>,
    slots: Vec<u32>,
    mul: u64,
    lengths: [u64; 4],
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
            lengths: [0; 4],
        }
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
    fn find(&self, value: &str) -> Option<usize> {
        let slots = &self.slots;
        if slots.is_empty() {
            return None;
        }
        let mixed = mix_hash(suffix_hash(value, self.mul));
        let fingerprint = (mixed >> 56) as u8;
        let mask = slots.len() - 1;
        let mut slot = (mixed as usize) & mask;
        loop {
            let entry = slots[slot];
            if entry == 0 {
                return None;
            }
            let index = (entry - 1) as usize;
            if self.fingerprints[index] == fingerprint && self.pattern(index) == value {
                return Some(index);
            }
            slot = (slot + 1) & mask;
        }
    }

    #[inline]
    fn contains(&self, value: &str, required: u8) -> bool {
        self.find(value)
            .is_some_and(|index| self.kinds[index] & required != 0)
    }

    fn insert(&mut self, value: &str, kind: u8) -> usize {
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
                return index;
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
        let bit = value.len() - 1;
        self.lengths[bit / 64] |= 1 << (bit % 64);
        debug_assert!(self.data.len() <= u32::MAX as usize);
        self.ends.push(self.data.len() as u32);
        self.fingerprints.push(fingerprint);
        self.kinds.push(kind);
        self.slots[slot] = self.ends.len() as u32;
        self.ends.len() - 1
    }

    #[inline]
    fn matches(&self, domain: &str, suffixes: u64) -> bool {
        if self.ends.len() == 1 {
            return domain
                .strip_suffix(self.data.as_str())
                .is_some_and(|prefix| {
                    prefix.is_empty() || (self.kinds[0] & DOMAIN_KIND != 0 && prefix.ends_with('.'))
                });
        }
        if domain.len() > 64 {
            return !self.ends.is_empty() && self.matches_long(domain);
        }
        let mut candidates = suffixes & self.lengths[0];
        while candidates != 0 {
            let len = candidates.trailing_zeros() as usize + 1;
            let required = if len == domain.len() {
                DOMAIN_KIND | FULL_KIND
            } else {
                DOMAIN_KIND
            };
            if self.contains(&domain[domain.len() - len..], required) {
                return true;
            }
            candidates &= candidates - 1;
        }
        false
    }

    fn matches_long(&self, domain: &str) -> bool {
        // A long name can have 127 labels. Probe only lengths present in this
        // index rather than hashing every suffix (or storing a bigger query).
        for (i, &lengths) in self.lengths.iter().enumerate() {
            let mut candidates = lengths;
            while candidates != 0 {
                let len = 64 * i + candidates.trailing_zeros() as usize + 1;
                if len >= domain.len() {
                    return len == domain.len() && self.contains(domain, DOMAIN_KIND | FULL_KIND);
                }
                let start = domain.len() - len;
                if domain.as_bytes()[start - 1] == b'.'
                    && self.contains(&domain[start..], DOMAIN_KIND)
                {
                    return true;
                }
                candidates &= candidates - 1;
            }
        }
        false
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
        } else if kind == Type::Substr && pattern.bytes().any(|b| b.is_ascii_uppercase()) {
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
            Type::Domain => {
                self.domains.insert(pattern, DOMAIN_KIND);
            }
            Type::Full => {
                self.domains.insert(pattern, FULL_KIND);
            }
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
            _ => match build_regex_set(&self.regexes) {
                Some(set) => SiteRegexes::Set(set),
                None => {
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

fn build_regex_set(patterns: &[String]) -> Option<RegexSet> {
    // Mirror regex::RegexSet's UTF-8 syntax, engine limits and match semantics.
    // For large collections of end-anchored expressions, literal prefix
    // extraction is expensive and unnecessary for reverse-anchored searches.
    // This is only an optimization hint: an escaped '$' is harmless here.
    let prefilter = patterns.len() < 32 || !patterns.iter().all(|pattern| pattern.ends_with('$'));
    let config = RegexSet::config()
        .match_kind(MatchKind::All)
        .utf8_empty(true)
        .which_captures(WhichCaptures::None)
        .nfa_size_limit(Some(10 << 20))
        .hybrid_cache_capacity(2 << 20)
        .auto_prefilter(prefilter);
    let mut builder = RegexSet::builder();
    builder.configure(config);
    if !prefilter
        && patterns
            .iter()
            .all(|pattern| pattern.is_ascii() && !pattern.contains("(?"))
    {
        // The public matcher rejects non-ASCII names before running regexes.
        // Parse with normal Unicode semantics (including case folding and
        // class operations), then avoid compiling unreachable UTF-8 paths.
        let ascii = ClassUnicode::new([ClassUnicodeRange::new('\0', '\x7f')]);
        let hirs = patterns
            .iter()
            .map(|pattern| {
                let hir = regex_syntax::parse(pattern).ok()?;
                if hir.properties().is_utf8() && small_expression(&hir, 0).is_some() {
                    Some(domain_hir(hir, &ascii))
                } else {
                    Some(hir)
                }
            })
            .collect::<Option<Vec<_>>>()?;
        return builder.build_many_from_hir(&hirs).ok();
    }
    builder.build_many(patterns).ok()
}

// Keep large expansions on the ordinary compiler/size-limit path. Bound
// recursion independently of the parser and charge repeated classes for
// their *original* ranges, not just the ASCII subset.
fn small_expression(hir: &Hir, depth: usize) -> Option<usize> {
    if depth > 32 {
        return None;
    }
    let cost = match hir.kind() {
        HirKind::Class(Class::Unicode(class)) => class.ranges().len() + 1,
        HirKind::Class(Class::Bytes(class)) => class.ranges().len() + 1,
        HirKind::Literal(literal) => literal.0.len() + 1,
        HirKind::Repetition(rep) => {
            let copies = rep.max.unwrap_or(rep.min.saturating_add(1)) as usize;
            small_expression(&rep.sub, depth + 1)?.checked_mul(copies.max(1))?
        }
        other => other.subs().iter().try_fold(1usize, |cost, child| {
            cost.checked_add(small_expression(child, depth + 1)?)
        })?,
    };
    (cost <= 4096).then_some(cost)
}

fn domain_hir(hir: Hir, ascii: &ClassUnicode) -> Hir {
    match hir.into_kind() {
        HirKind::Class(Class::Unicode(mut class)) => {
            if !class.is_ascii() {
                class.intersect(ascii);
            }
            Hir::class(Class::Unicode(class))
        }
        HirKind::Class(class) => Hir::class(class),
        HirKind::Repetition(mut rep) => {
            *rep.sub = domain_hir(*rep.sub, ascii);
            Hir::repetition(rep)
        }
        HirKind::Capture(mut capture) => {
            *capture.sub = domain_hir(*capture.sub, ascii);
            Hir::capture(capture)
        }
        HirKind::Concat(parts) => {
            Hir::concat(parts.into_iter().map(|h| domain_hir(h, ascii)).collect())
        }
        HirKind::Alternation(parts) => {
            Hir::alternation(parts.into_iter().map(|h| domain_hir(h, ascii)).collect())
        }
        HirKind::Literal(literal) => Hir::literal(literal.0),
        HirKind::Empty => Hir::empty(),
        HirKind::Look(look) => Hir::look(look),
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

/// A single name shared by an ordered series of domain rules. Validation and
/// case folding happen at most once, and only if a rule actually needs them.
/// Matcher results are never cached: live entries still follow registry swaps.
pub struct DomainQuery<'a> {
    name: &'a str,
    normalized: OnceCell<Option<(Cow<'a, str>, u64)>>,
}

impl<'a> DomainQuery<'a> {
    #[inline]
    pub fn new(name: &'a str) -> Self {
        Self {
            name,
            normalized: OnceCell::new(),
        }
    }

    #[inline]
    fn lowercase(&self) -> Option<&(Cow<'a, str>, u64)> {
        self.normalized
            .get_or_init(|| match classify(self.name) {
                (DomainClass::Invalid, _) => None,
                (DomainClass::Lowercase, mask) => Some((Cow::Borrowed(self.name), mask)),
                (DomainClass::Uppercase, mask) => {
                    Some((Cow::Owned(self.name.to_ascii_lowercase()), mask))
                }
            })
            .as_ref()
    }

    /// Invalid names never match, even for an inverted rule.
    #[inline]
    pub fn matches(&self, matcher: &GeoSiteMatcher, invert: bool) -> bool {
        self.lowercase()
            .is_some_and(|(name, mask)| matcher.matches_lowercase(name, *mask) != invert)
    }

    #[inline]
    pub fn matches_any(&self, entries: &[(Arc<GeoSiteMatcher>, bool)]) -> bool {
        !entries.is_empty()
            && self.lowercase().is_some_and(|(name, mask)| {
                entries
                    .iter()
                    .any(|(matcher, invert)| matcher.matches_lowercase(name, *mask) != *invert)
            })
    }
}

/// A run of static, positive Full/Domain rules, indexed by suffix rather
/// than scanned rule-by-rule. Priority is rule order, not longest suffix.
#[derive(Debug, Default)]
pub struct OrderedDomains {
    index: DomainIndex,
    // First rule for a subdomain, first rule for an exact match.
    winners: Vec<[usize; 2]>,
}

impl OrderedDomains {
    /// Append a validated literal matcher. Return false without modifying the
    /// index for live entries, regexes, substrings or an oversized combined arena.
    pub fn push(&mut self, matcher: &GeoSiteMatcher, rule: usize) -> bool {
        let domains = &matcher.domains;
        if matcher.live.is_some()
            || !matcher.substrings.patterns.is_empty()
            || !matches!(matcher.regexes, SiteRegexes::None)
            || self
                .index
                .data
                .len()
                .checked_add(domains.data.len())
                .is_none_or(|n| n > u32::MAX as usize)
        {
            return false;
        }
        for (i, &kind) in domains.kinds.iter().enumerate() {
            let slot = self.index.insert(domains.pattern(i), kind);
            if slot == self.winners.len() {
                self.winners.push([usize::MAX; 2]);
            }
            let first = &mut self.winners[slot];
            first[1] = first[1].min(rule);
            if kind & DOMAIN_KIND != 0 {
                first[0] = first[0].min(rule);
            }
        }
        true
    }

    pub fn first(&self, query: &DomainQuery<'_>) -> Option<usize> {
        let (name, suffixes) = query.lowercase()?;
        let mut winner = usize::MAX;
        let mut probe = |suffix: &str| {
            if let Some(slot) = self.index.find(suffix) {
                let exact = usize::from(suffix.len() == name.len());
                winner = winner.min(self.winners[slot][exact]);
            }
        };
        if name.len() <= 64 {
            let mut candidates = *suffixes & self.index.lengths[0];
            while candidates != 0 {
                let len = candidates.trailing_zeros() as usize + 1;
                probe(&name[name.len() - len..]);
                candidates &= candidates - 1;
            }
        } else {
            for (i, &lengths) in self.index.lengths.iter().enumerate() {
                let mut candidates = lengths;
                while candidates != 0 {
                    let len = 64 * i + candidates.trailing_zeros() as usize + 1;
                    if len > name.len() {
                        break;
                    }
                    let start = name.len() - len;
                    if start == 0 || name.as_bytes()[start - 1] == b'.' {
                        probe(&name[start..]);
                    }
                    candidates &= candidates - 1;
                }
            }
        }
        (winner != usize::MAX).then_some(winner)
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
        let (class, suffixes) = classify(domain);
        match class {
            DomainClass::Invalid => false,
            DomainClass::Lowercase => self.matches_lowercase(domain, suffixes) != invert,
            DomainClass::Uppercase => {
                let lowered = domain.to_ascii_lowercase();
                self.matches_lowercase(&lowered, suffixes) != invert
            }
        }
    }

    #[inline]
    fn matches_lowercase(&self, domain: &str, suffixes: u64) -> bool {
        if let Some(live) = &self.live {
            return live.current().matches_lowercase(domain, suffixes);
        }
        self.domains.matches(domain, suffixes)
            || self.substrings.is_match(domain)
            || self.regexes.is_match(domain)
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
    classify(domain).0
}

/// For names up to 64 bytes, bit n-1 means a suffix of length n starts
/// at a label boundary (including the entire name). Keep a final root dot
/// in the length but exclude it from the label validity checks.
#[inline]
fn classify(domain: &str) -> (DomainClass, u64) {
    let trimmed = domain.strip_suffix('.').unwrap_or(domain);
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || bytes.len() > 253 {
        return (DomainClass::Invalid, 0);
    }
    if domain.len() > 64 {
        return (classify_long(bytes), 0);
    }
    let mut flags = 0u8;
    let mut dots = 0u64;
    for &byte in bytes {
        flags |= DOMAIN_FLAGS[byte as usize];
        dots = (dots << 1) | u64::from(byte == b'.');
    }
    if flags & 1 != 0 {
        return (DomainClass::Invalid, 0);
    }
    let class = if flags & 2 != 0 {
        DomainClass::Uppercase
    } else {
        DomainClass::Lowercase
    };
    // Reject a leading, trailing or adjacent dot. A label can only exceed
    // 63 bytes here if the entire 64-byte name is a single label.
    if dots & (1 | (1 << (bytes.len() - 1)) | (dots << 1)) != 0 || bytes.len() == 64 && dots == 0 {
        return (DomainClass::Invalid, 0);
    }
    let parents = if domain.len() == bytes.len() {
        dots >> 1
    } else {
        dots
    };
    (class, parents | (1 << (domain.len() - 1)))
}

fn classify_long(bytes: &[u8]) -> DomainClass {
    let mut flags = 0u8;
    let mut len = 0;
    for &byte in bytes {
        flags |= DOMAIN_FLAGS[byte as usize];
        if byte == b'.' {
            if !(1..=63).contains(&len) {
                return DomainClass::Invalid;
            }
            len = 0;
        } else {
            len += 1;
        }
    }
    if flags & 1 != 0 || !(1..=63).contains(&len) {
        DomainClass::Invalid
    } else if flags & 2 != 0 {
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
    fn suffix_lengths_and_inversion_match_reference_across_word_boundaries() {
        let longest = "a.".repeat(126) + "z";
        for len in 1..=longest.len() {
            let mut suffix = longest[longest.len() - len..].to_owned();
            if suffix.starts_with('.') {
                suffix.replace_range(..1, "B");
            }
            for name in [&suffix, &format!("{suffix}.")] {
                for kind in [Type::Domain, Type::Full] {
                    let mut reference = RefMatcher::default();
                    reference.push(kind, name);
                    reference.push(Type::Domain, "elsewhere");
                    let matcher = GeoSiteMatcher::new([
                        Domain {
                            r#type: kind.into(),
                            ..domain(name, &[])
                        },
                        domain("elsewhere", &[]),
                    ])
                    .unwrap();
                    for input in [
                        name.to_ascii_uppercase(),
                        format!("x.{name}"),
                        format!("x{name}"),
                        format!(".{name}"),
                    ] {
                        let query = DomainQuery::new(&input);
                        let hit = reference.contains(&input);
                        assert_eq!(matcher.contains(&input), hit, "{kind:?}: {input}");
                        assert_eq!(query.matches(&matcher, false), hit);
                        assert_eq!(
                            query.matches(&matcher, true),
                            !hit && ref_validate(&input) != DomainClass::Invalid
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn duplicate_kinds_survive_growth_and_singleton_matching() {
        for extra in [0, 512] {
            let mut entries = vec![
                Domain {
                    r#type: Type::Full.into(),
                    ..domain("exact.test", &[])
                },
                domain("EXACT.TEST", &[]),
            ];
            entries.extend((0..extra).map(|i| domain(&format!("d{i}.test"), &[])));
            let matcher = GeoSiteMatcher::new(entries).unwrap();
            assert!(matcher.contains("Exact.Test"));
            assert!(matcher.contains("sub.exact.test"));
            assert!(!matcher.contains("notexact.test"));
        }
    }

    #[test]
    fn anchored_regex_set_preserves_utf8_syntax_and_match_semantics() {
        let mut patterns: Vec<_> = (0..32).map(|i| format!(r"^d{i}\.test$")).collect();
        patterns.extend(
            [r"(?i)^K\d+$", r"^\p{Greek}+$", r"cost\$", r"(?:^|\.)tail$"].map(str::to_owned),
        );
        let reference = regex::RegexSet::new(&patterns).unwrap();
        let set = build_regex_set(&patterns).unwrap();
        for text in [
            "d31.test",
            "foo.d31.test",
            "d32.test",
            "K42",
            "α",
            "cost$more",
            "a.tail",
            "tail.",
        ] {
            assert_eq!(set.is_match(text), reference.is_match(text), "{text}");
        }
        let bad_index = patterns.len();
        patterns.push(r"(?-u:\xFF)$".into());
        let entries = patterns.into_iter().map(|value| Domain {
            r#type: Type::Regex.into(),
            value,
            ..Default::default()
        });
        assert!(
            matches!(GeoSiteMatcher::new(entries), Err(MatcherError::Regex { index, .. }) if index == bad_index)
        );
    }

    #[test]
    fn domain_regex_specialization_preserves_ascii_classes_and_limits() {
        let mut patterns: Vec<_> = (0..32).map(|i| format!(r"^d{i}\.test$")).collect();
        patterns.extend(
            [
                r"^(\w+)\.\d{1,4}$",
                r"^\p{Greek}+$",
                r"^[^xy]+\.z$",
                r"^\S+a$",
                r"^q[^a-z]*$",
            ]
            .map(str::to_owned),
        );
        let reference = regex::RegexSet::new(&patterns).unwrap();
        let make = |patterns: &[String]| {
            GeoSiteMatcher::new(patterns.iter().map(|value| Domain {
                r#type: Type::Regex.into(),
                value: value.clone(),
                ..Default::default()
            }))
        };
        let matcher = make(&patterns).unwrap();
        assert!(matches!(matcher.regexes, SiteRegexes::Set(_)));
        for name in [
            "D31.test",
            "abc.9",
            "a_.1234",
            "qw",
            "q-",
            "abc.z",
            "ax.z",
            "qa",
            "d123.test",
        ] {
            assert_eq!(
                matcher.contains(name),
                reference.is_match(&name.to_ascii_lowercase()),
                "{name}"
            );
        }
        assert!(!matcher.contains("α"));
        let index = patterns.len();
        patterns.push(r"^\w{1000000}$".into());
        assert!(
            matches!(make(&patterns), Err(MatcherError::Regex { index: bad, .. }) if bad == index)
        );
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
