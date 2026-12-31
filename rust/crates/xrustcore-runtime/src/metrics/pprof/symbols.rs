#[cfg(any(target_os = "linux", target_os = "android"))]
use std::fmt::Write as _;

const MAX_ADDRESSES: usize = 256;
const MAX_WORD_BYTES: usize = 4096; // bufio.Reader's default in Go's handler.

pub(super) fn lookup(input: &[u8]) -> String {
    let mut addresses = Vec::new();
    let mut buffered_too_long = false;
    for (index, word) in input.split(|&byte| byte == b'+').enumerate() {
        if index == MAX_ADDRESSES {
            break;
        }
        if word.len() >= MAX_WORD_BYTES {
            buffered_too_long = true;
            break;
        }
        if let Some(address) = parse_address(word).filter(|&address| address != 0) {
            addresses.push(address);
        }
    }
    let mut output = String::from("num_symbols: 1\n");
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if !addresses.is_empty() {
        let resolved = elf::resolve(&addresses);
        for address in addresses {
            if let Some(name) = resolved.get(&address) {
                let _ = writeln!(output, "{address:#x} {name}");
            }
        }
    }
    if buffered_too_long {
        output.push_str("reading request: bufio: buffer full\n");
    }
    output
}

fn parse_address(word: &[u8]) -> Option<u64> {
    let (radix, digits, prefix) = match word {
        [b'0', b'x' | b'X', tail @ ..] => (16, tail, true),
        [b'0', b'o' | b'O', tail @ ..] => (8, tail, true),
        [b'0', b'b' | b'B', tail @ ..] => (2, tail, true),
        [b'0', tail @ ..] if !tail.is_empty() => (8, tail, true),
        _ => (10, word, false),
    };
    let mut value = 0u64;
    let mut previous_digit = prefix;
    for &byte in digits {
        if byte == b'_' && previous_digit {
            previous_digit = false;
            continue;
        }
        let digit = char::from(byte).to_digit(radix)?;
        value = value
            .checked_mul(u64::from(radix))?
            .checked_add(digit.into())?;
        previous_digit = true;
    }
    (previous_digit && !digits.is_empty()).then_some(value)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod elf {
    use std::{
        cell::Cell,
        collections::BTreeMap,
        fs::{self, File},
        ops::Range,
        path::Path,
    };

    use object::{Object, ObjectSegment, ObjectSymbol, ReadCache, ReadRef, SymbolKind};

    use crate::metrics::process::proc_text;

    const MAX_MAPS_BYTES: u64 = 256 * 1024;
    const MAX_ELF_BYTES: u64 = 32 * 1024 * 1024;
    const MAX_MAPPED_FILES: usize = 8;

    pub(super) fn resolve(addresses: &[u64]) -> BTreeMap<u64, String> {
        let Ok(maps) = proc_text("/proc/self/maps", MAX_MAPS_BYTES) else {
            return BTreeMap::new();
        };
        let mut files = BTreeMap::<&str, Vec<(u64, u64)>>::new();
        for (path, start, end, offset) in maps.lines().filter_map(mapping) {
            for &address in addresses {
                if (start..end).contains(&address)
                    && let Some(offset) = offset.checked_add(address - start)
                {
                    files.entry(path).or_default().push((offset, address));
                }
            }
        }
        let bytes_remaining = Cell::new(MAX_ELF_BYTES);
        let mut resolved = BTreeMap::new();
        for (path, addresses) in files.into_iter().take(MAX_MAPPED_FILES) {
            let Some(cache) = open_object(Path::new(path)) else {
                continue;
            };
            let Ok(file) = object::File::parse(BoundedObject {
                cache: &cache,
                remaining: &bytes_remaining,
            }) else {
                continue;
            };
            let mut mapped: Vec<_> = addresses
                .into_iter()
                .filter_map(|(offset, address)| {
                    file.segments()
                        .find_map(|segment| {
                            let (start, size) = segment.file_range();
                            let relative = offset.checked_sub(start)?;
                            (relative < size).then(|| segment.address().saturating_add(relative))
                        })
                        .map(|virtual_address| (virtual_address, address))
                })
                .collect();
            mapped.sort_unstable();
            let mut best = BTreeMap::<u64, (u64, &str)>::new();
            for symbol in file.symbols().chain(file.dynamic_symbols()) {
                // Checking definitions of local untyped symbols can read
                // their names. Only examine definitions of code symbols.
                if symbol.kind() != SymbolKind::Text || !symbol.is_definition() {
                    continue;
                }
                let start = symbol.address();
                let size = symbol.size().max(1);
                let index = mapped.partition_point(|&(pc, _)| pc < start);
                if mapped.get(index).is_none_or(|&(pc, _)| pc - start >= size) {
                    continue;
                }
                let Ok(name) = symbol.name() else { continue };
                for &(pc, address) in &mapped[index..] {
                    if pc - start >= size {
                        break;
                    }
                    let entry = best.entry(address).or_insert((start, name));
                    if start > entry.0 {
                        *entry = (start, name);
                    }
                }
            }
            for (address, (_, name)) in best {
                // Bound demangling work and keep each record on one line.
                let end = name.floor_char_boundary(2048);
                let name: String = format!("{:#}", rustc_demangle::demangle(&name[..end]))
                    .chars()
                    .take(512)
                    .map(|ch| if ch.is_control() { '?' } else { ch })
                    .collect();
                resolved.insert(address, name);
            }
        }
        resolved
    }

    fn open_object(path: &Path) -> Option<ReadCache<File>> {
        if !fs::metadata(path).ok()?.is_file() {
            return None;
        }
        Some(ReadCache::new(File::open(path).ok()?))
    }

    // Read only ELF headers and symbol data, not the whole binary or its
    // DWARF sections. Bound each allocation before the cache can read it.
    #[derive(Clone, Copy)]
    struct BoundedObject<'a> {
        cache: &'a ReadCache<File>,
        remaining: &'a Cell<u64>,
    }

    impl BoundedObject<'_> {
        fn charge(self, size: u64) -> Result<(), ()> {
            self.remaining
                .set(self.remaining.get().checked_sub(size).ok_or(())?);
            Ok(())
        }
    }

    impl<'a> ReadRef<'a> for BoundedObject<'a> {
        fn len(self) -> Result<u64, ()> {
            self.cache.len()
        }

        fn read_bytes_at(self, offset: u64, size: u64) -> Result<&'a [u8], ()> {
            self.charge(size)?;
            self.cache.read_bytes_at(offset, size)
        }

        fn read_bytes_at_until(self, range: Range<u64>, delimiter: u8) -> Result<&'a [u8], ()> {
            self.charge(range.end.saturating_sub(range.start).min(4096))?;
            self.cache.read_bytes_at_until(range, delimiter)
        }
    }

    fn mapping(line: &str) -> Option<(&str, u64, u64, u64)> {
        let mut fields = line.splitn(6, ' ');
        let (start, end) = fields.next()?.split_once('-')?;
        if fields.next()?.as_bytes().get(2) != Some(&b'x') {
            return None;
        }
        let offset = fields.next()?;
        let path = fields.nth(2)?.trim_start();
        if !path.starts_with('/') || path.ends_with(" (deleted)") {
            return None;
        }
        let hex = |value| u64::from_str_radix(value, 16).ok();
        Some((path, hex(start)?, hex(end)?, hex(offset)?))
    }
}
