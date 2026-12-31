//! Replay journal compatible with Go `tools/route12d/replay_linux.go`.
//!
//! Three slots rotate every 30-second bucket. Each file is 16-byte header
//! (`HrayR12\x01` + big-endian bucket) followed by 32-byte SHA-256 digests.
//! An advisory `flock` serializes processes; file permissions and ownership
//! are validated on every claim.

use std::collections::HashSet;

pub(crate) const MAX_REPLAYS_PER_BUCKET: usize = 16_384;

#[derive(Debug, thiserror::Error)]
pub enum ReplayError {
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("expected a clean absolute path")]
    NotCleanAbsolute,
    #[error("expected a private directory owned by the service user (0700)")]
    DirectoryPermissions,
    #[error("shared replay journal requires Linux")]
    Unsupported,
    #[error("expected a private regular journal file (0600) without hard links")]
    JournalPermissions,
    #[error("invalid replay header")]
    InvalidHeader,
    #[error("replay journal is ahead of the clock")]
    AheadOfClock,
    #[error("active replay journal disappeared")]
    ActiveJournalDisappeared,
    #[error("truncated replay journal")]
    Truncated,
    #[error("duplicate replay journal entry")]
    DuplicateEntry,
    #[error("replay journal exceeds the bucket capacity")]
    JournalTooLarge,
    #[error("could not reserve replay tracking memory")]
    Capacity,
    #[error("replay lock: deadline exceeded")]
    DeadlineExceeded,
    #[error("replay journal task failed")]
    Internal,
}

#[cfg(target_os = "linux")]
mod imp {
    use std::{
        fs::{File, OpenOptions, TryLockError},
        os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
        path::Path,
        time::{Duration, Instant},
    };

    use rustix::{fs::OFlags, process::geteuid};

    use super::{HashSet, MAX_REPLAYS_PER_BUCKET, ReplayError};

    const MAGIC: &[u8; 8] = b"HrayR12\x01";
    const HEADER_SIZE: u64 = 16;
    const SLOTS: i64 = 3;
    const DIGEST_SIZE: usize = 32;
    const MAX_FILE_SIZE: u64 = HEADER_SIZE + (MAX_REPLAYS_PER_BUCKET * DIGEST_SIZE) as u64;

    fn clean_absolute(path: &str) -> bool {
        if !path.starts_with('/') {
            return false;
        }
        if path.len() == 1 {
            return true;
        }
        if path.ends_with('/') {
            return false;
        }
        path[1..]
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
    }

    pub(crate) fn check_replay_dir(dir: &str) -> Result<(), ReplayError> {
        if !clean_absolute(dir) {
            return Err(ReplayError::NotCleanAbsolute);
        }
        let info = std::fs::symlink_metadata(dir)?;
        if !info.is_dir() || info.mode() & 0o777 != 0o700 || info.uid() != geteuid().as_raw() {
            return Err(ReplayError::DirectoryPermissions);
        }
        Ok(())
    }

    fn lock_journal(f: &File, deadline: Option<Instant>) -> Result<(), ReplayError> {
        let mut delay = Duration::from_millis(1);
        loop {
            match f.try_lock() {
                Ok(()) => return Ok(()),
                Err(TryLockError::WouldBlock) => {
                    let wait = match deadline {
                        Some(deadline) => {
                            let remaining = deadline.saturating_duration_since(Instant::now());
                            if remaining.is_zero() {
                                return Err(ReplayError::DeadlineExceeded);
                            }
                            delay.min(remaining)
                        }
                        None => delay,
                    };
                    std::thread::sleep(wait);
                    delay = (delay * 2).min(Duration::from_millis(10));
                }
                Err(TryLockError::Error(e)) => return Err(ReplayError::Io(e)),
            }
        }
    }

    fn metadata_private(f: &File) -> Result<u64, ReplayError> {
        let info = f.metadata()?;
        if !info.is_file()
            || info.mode() & 0o777 != 0o600
            || info.nlink() != 1
            || info.uid() != geteuid().as_raw()
        {
            return Err(ReplayError::JournalPermissions);
        }
        Ok(info.len())
    }

    pub(crate) fn claim_replay(
        dir: &Path,
        bucket: i64,
        known: &mut HashSet<[u8; 32]>,
        sum: [u8; 32],
        deadline: Option<Instant>,
    ) -> Result<bool, ReplayError> {
        let slot = bucket % SLOTS;
        let name = dir.join(format!("route12-v1-{slot}"));
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
        let f = options.open(&name)?;
        lock_journal(&f, deadline)?;
        let mut size = metadata_private(&f)?;
        if size != 0 {
            let mut header = [0u8; HEADER_SIZE as usize];
            f.read_exact_at(&mut header, 0)?;
            if &header[..8] != MAGIC {
                return Err(ReplayError::InvalidHeader);
            }
            let stored_u = u64::from_be_bytes([
                header[8], header[9], header[10], header[11], header[12], header[13], header[14],
                header[15],
            ]);
            if stored_u > i64::MAX as u64 {
                return Err(ReplayError::InvalidHeader);
            }
            let stored = stored_u as i64;
            if stored % SLOTS != slot {
                return Err(ReplayError::InvalidHeader);
            }
            if stored > bucket {
                return Err(ReplayError::AheadOfClock);
            }
            if stored < bucket {
                size = 0;
            }
        }
        if size == 0 {
            if !known.is_empty() {
                return Err(ReplayError::ActiveJournalDisappeared);
            }
            f.set_len(0)?;
            let mut header = [0u8; HEADER_SIZE as usize];
            header[..8].copy_from_slice(MAGIC);
            header[8..].copy_from_slice(&(bucket as u64).to_be_bytes());
            f.write_all_at(&header, 0)?;
            size = HEADER_SIZE;
        }
        if size > MAX_FILE_SIZE {
            return Err(ReplayError::JournalTooLarge);
        }
        let offset = HEADER_SIZE
            .checked_add(
                (known.len() as u64)
                    .checked_mul(DIGEST_SIZE as u64)
                    .ok_or(ReplayError::Truncated)?,
            )
            .ok_or(ReplayError::Truncated)?;
        if size < offset || (size - offset) % DIGEST_SIZE as u64 != 0 {
            return Err(ReplayError::Truncated);
        }
        if size == MAX_FILE_SIZE {
            return Ok(false);
        }
        let mut pos = offset;
        let mut buf = [0u8; 8192];
        // A bad tail or failed read must not advance the cached file offset.
        let tail_len = ((size - offset) / DIGEST_SIZE as u64) as usize;
        let mut tail = HashSet::new();
        tail.try_reserve(tail_len)
            .map_err(|_| ReplayError::Capacity)?;
        while pos < size {
            let remaining = (size - pos) as usize;
            let chunk_len = remaining.min(buf.len());
            let chunk = &mut buf[..chunk_len];
            f.read_exact_at(chunk, pos)?;
            for digest in chunk.as_chunks::<DIGEST_SIZE>().0 {
                if known.contains(digest) || !tail.insert(*digest) {
                    return Err(ReplayError::DuplicateEntry);
                }
                pos += DIGEST_SIZE as u64;
            }
        }
        known
            .try_reserve(tail_len + 1)
            .map_err(|_| ReplayError::Capacity)?;
        if known.contains(&sum) || tail.contains(&sum) {
            known.extend(tail);
            return Ok(false);
        }
        f.write_all_at(&sum, size)?;
        known.extend(tail);
        Ok(true)
    }
}

#[cfg(target_os = "linux")]
pub(crate) use imp::{check_replay_dir, claim_replay};

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    pub(crate) fn check_replay_dir(_dir: &str) -> Result<(), ReplayError> {
        Err(ReplayError::Unsupported)
    }

    pub(crate) fn claim_replay(
        _dir: &std::path::Path,
        _bucket: i64,
        _known: &mut HashSet<[u8; 32]>,
        _sum: [u8; 32],
        _deadline: Option<std::time::Instant>,
    ) -> Result<bool, ReplayError> {
        Err(ReplayError::Unsupported)
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) use imp::{check_replay_dir, claim_replay};

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::{
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        time::{Duration, Instant},
    };

    use super::*;

    fn private_dir() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_path_buf();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        (tmp, path)
    }

    #[test]
    fn journal_format_and_reuse() {
        let (_tmp, dir) = private_dir();
        let d = dir.to_str().unwrap();
        check_replay_dir(d).unwrap();
        let mut known = HashSet::new();
        let sum = [7u8; 32];
        let now = Instant::now() + Duration::from_secs(5);
        assert!(claim_replay(&dir, 200, &mut known, sum, Some(now)).unwrap());
        known.insert(sum);
        let file = dir.join("route12-v1-2");
        let bytes = std::fs::read(&file).unwrap();
        assert_eq!(&bytes[..8], b"HrayR12\x01");
        assert_eq!(&bytes[8..16], &200u64.to_be_bytes());
        assert_eq!(&bytes[16..], &sum);
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!claim_replay(&dir, 200, &mut known, sum, Some(now)).unwrap());
        // A second process/dispatcher sees the digest tail.
        let mut other = HashSet::new();
        let next = [8u8; 32];
        assert!(claim_replay(&dir, 200, &mut other, next, Some(now)).unwrap());
        assert!(!other.contains(&next));
        other.insert(next);
        assert_eq!(other.len(), 2);
        assert!(other.contains(&sum));
        assert!(!claim_replay(&dir, 200, &mut known, next, Some(now)).unwrap());
        assert!(known.contains(&next));
        // Rotation by later bucket resets the slot once it is accepted.
        let mut fresh = HashSet::new();
        assert!(claim_replay(&dir, 203, &mut fresh, [9u8; 32], Some(now)).unwrap());
        let bytes = std::fs::read(&file).unwrap();
        assert_eq!(&bytes[8..16], &203u64.to_be_bytes());
        assert_eq!(bytes.len(), 16 + 32);
        // Ahead of clock and malformed header rejections.
        let mut ahead = HashSet::new();
        assert!(matches!(
            claim_replay(&dir, 200, &mut ahead, [1u8; 32], Some(now)),
            Err(ReplayError::AheadOfClock)
        ));
        std::fs::write(&file, b"garbage-not-a-journal").unwrap();
        set_mode(&file, 0o600);
        let mut bad = HashSet::new();
        assert!(matches!(
            claim_replay(&dir, 203, &mut bad, [1u8; 32], Some(now)),
            Err(ReplayError::InvalidHeader)
        ));
    }

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn journal_fails_closed() {
        let (_tmp, dir) = private_dir();
        let d = dir.to_str().unwrap();
        let now = Instant::now() + Duration::from_secs(5);
        let mut known = HashSet::new();
        assert!(claim_replay(&dir, 10, &mut known, [1u8; 32], Some(now)).unwrap());
        known.insert([1u8; 32]);
        let file = dir.join("route12-v1-1");
        // Truncated tail.
        let len = std::fs::metadata(&file).unwrap().len();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&file)
            .unwrap()
            .set_len(len - 1)
            .unwrap();
        let mut fresh = HashSet::new();
        assert!(matches!(
            claim_replay(&dir, 10, &mut fresh, [2u8; 32], Some(now)),
            Err(ReplayError::Truncated)
        ));
        // Duplicate digest in tail.
        let mut content = std::fs::read(&file).unwrap();
        content.push(1);
        content.extend_from_slice(&[1u8; 32]);
        std::fs::write(&file, content).unwrap();
        set_mode(&file, 0o600);
        let mut fresh = HashSet::new();
        assert!(matches!(
            claim_replay(&dir, 10, &mut fresh, [2u8; 32], Some(now)),
            Err(ReplayError::DuplicateEntry)
        ));
        // Wrong permissions on journal file.
        set_mode(&file, 0o644);
        let mut fresh = HashSet::new();
        assert!(matches!(
            claim_replay(&dir, 10, &mut fresh, [2u8; 32], Some(now)),
            Err(ReplayError::JournalPermissions)
        ));
        // Wrong directory permissions and unclean paths.
        set_mode(&dir, 0o755);
        assert!(matches!(
            check_replay_dir(d),
            Err(ReplayError::DirectoryPermissions)
        ));
        assert!(matches!(
            check_replay_dir("/tmp/route12/../x"),
            Err(ReplayError::NotCleanAbsolute)
        ));
        assert!(matches!(
            check_replay_dir("relative"),
            Err(ReplayError::NotCleanAbsolute)
        ));
    }

    #[test]
    fn lock_timeout_is_recoverable() {
        let (_tmp, dir) = private_dir();
        let now = Instant::now() + Duration::from_secs(5);
        let mut known = HashSet::new();
        assert!(claim_replay(&dir, 200, &mut known, [1u8; 32], Some(now)).unwrap());
        let file = dir.join("route12-v1-2");
        let holder = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&file)
            .unwrap();
        holder.try_lock().unwrap();
        let mut fresh = HashSet::new();
        let deadline = Instant::now() + Duration::from_millis(20);
        assert!(matches!(
            claim_replay(&dir, 200, &mut fresh, [2u8; 32], Some(deadline)),
            Err(ReplayError::DeadlineExceeded)
        ));
        holder.unlock().unwrap();
        assert!(claim_replay(&dir, 200, &mut fresh, [2u8; 32], Some(now)).unwrap());
    }

    #[test]
    fn journal_capacity_and_rotation() {
        let (_tmp, dir) = private_dir();
        let file = dir.join("route12-v1-2");
        let mut bytes = b"HrayR12\x01".to_vec();
        bytes.extend_from_slice(&200u64.to_be_bytes());
        for index in 0..MAX_REPLAYS_PER_BUCKET - 1 {
            let mut digest = [0; 32];
            digest[..8].copy_from_slice(&(index as u64).to_be_bytes());
            bytes.extend_from_slice(&digest);
        }
        std::fs::write(&file, &bytes).unwrap();
        set_mode(&file, 0o600);
        let mut seen = HashSet::new();
        assert!(claim_replay(&dir, 200, &mut seen, [1; 32], None).unwrap());
        let full = std::fs::read(&file).unwrap();
        assert_eq!(&full[..bytes.len()], bytes);
        assert_eq!(full.len(), 16 + 32 * MAX_REPLAYS_PER_BUCKET);
        assert!(!claim_replay(&dir, 200, &mut seen, [2; 32], None).unwrap());
        let mut second = HashSet::new();
        assert!(!claim_replay(&dir, 200, &mut second, [0; 32], None).unwrap());
        assert_eq!(std::fs::read(&file).unwrap(), full);

        bytes = full;
        bytes.extend_from_slice(&[0; 32]);
        std::fs::write(&file, bytes).unwrap();
        assert!(matches!(
            claim_replay(&dir, 200, &mut second, [3; 32], None),
            Err(ReplayError::JournalTooLarge)
        ));
        assert!(second.is_empty());
        assert!(claim_replay(&dir, 203, &mut second, [3; 32], None).unwrap());
        assert_eq!(std::fs::metadata(&file).unwrap().len(), 48);
    }

    #[test]
    fn journal_tail_sync_symlink_and_directory_errors() {
        let (_tmp, dir) = private_dir();
        let file = dir.join("route12-v1-2");
        let a = [0x11; 32];
        let b = [0x22; 32];
        let c = [0x33; 32];
        let mut bytes = b"HrayR12\x01".to_vec();
        bytes.extend_from_slice(&200u64.to_be_bytes());
        bytes.extend_from_slice(&a);
        bytes.extend_from_slice(&b);
        std::fs::write(&file, &bytes).unwrap();
        set_mode(&file, 0o600);
        // A restarted process with one cached entry reads the remaining tail,
        // appends a new digest, and keeps the local index in sync.
        let mut seen = HashSet::new();
        seen.insert(a);
        assert!(claim_replay(&dir, 200, &mut seen, c, None).unwrap());
        assert_eq!(seen.len(), 2);
        assert!(seen.contains(&a) && seen.contains(&b));
        seen.insert(c);
        assert_eq!(seen.len(), 3);
        let full = std::fs::read(&file).unwrap();
        assert_eq!(full.len(), 16 + 3 * 32);
        // A fresh process sees the whole journal and recognizes duplicates.
        let mut fresh = HashSet::new();
        assert!(!claim_replay(&dir, 200, &mut fresh, c, None).unwrap());
        assert_eq!(fresh.len(), 3);
        assert!(fresh.contains(&c));
        let d = [0x44; 32];
        assert!(claim_replay(&dir, 200, &mut fresh, d, None).unwrap());
        assert!(!fresh.contains(&d)); // Caller adds the accepted digest.
        fresh.insert(d);
        assert_eq!(std::fs::read(&file).unwrap().len(), 16 + 4 * 32);

        // O_NOFOLLOW rejects a symlink journal instead of following it.
        let link_target = dir.join("target");
        std::fs::write(&link_target, &full).unwrap();
        set_mode(&link_target, 0o600);
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&link_target, &file).unwrap();
        let mut symlink_seen = HashSet::new();
        assert!(matches!(
            claim_replay(&dir, 200, &mut symlink_seen, [0x55; 32], None),
            Err(ReplayError::Io(_))
        ));
        assert!(symlink_seen.is_empty());
        // A directory in place of the journal is not a private regular file.
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        let mut dir_seen = HashSet::new();
        assert!(matches!(
            claim_replay(&dir, 200, &mut dir_seen, [0x66; 32], None),
            Err(ReplayError::Io(_) | ReplayError::JournalPermissions)
        ));
    }

    #[test]
    fn arbitrary_journal_tails_never_panic_or_partially_advance_known() {
        let (_tmp, dir) = private_dir();
        let file = dir.join("route12-v1-2");
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for iteration in 0..512u32 {
            let mut next = || {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                state.wrapping_mul(0x2545_f491_4f6c_dd1d)
            };
            let mut bytes = if iteration % 17 == 0 {
                // Random malformed header and tail.
                let len = next() as usize % 200;
                (0..len).map(|_| next() as u8).collect::<Vec<_>>()
            } else {
                let mut bytes = b"HrayR12\x01".to_vec();
                let bucket = if iteration % 11 == 0 {
                    let stale = 197 + (iteration as i64 % 3) * 3;
                    stale.max(0)
                } else {
                    200
                };
                bytes.extend_from_slice(&(bucket as u64).to_be_bytes());
                let tail = next() as usize % 1024;
                for _ in 0..tail {
                    bytes.push(next() as u8);
                }
                bytes
            };
            if iteration % 31 == 0 {
                bytes.truncate(bytes.len().min(16));
            }
            std::fs::write(&file, &bytes).unwrap();
            set_mode(&file, 0o600);
            let mut known = HashSet::new();
            let result = claim_replay(&dir, 200, &mut known, [0xab; 32], None);
            match result {
                Ok(accepted) => {
                    assert!(known.len() <= MAX_REPLAYS_PER_BUCKET);
                    assert!(accepted || known.contains(&[0xab; 32]) || bytes.len() == 16);
                    let written = std::fs::read(&file).unwrap();
                    assert!(written.len() <= 16 + MAX_REPLAYS_PER_BUCKET * 32);
                    assert!(written.len() >= 16);
                }
                Err(_) => {
                    assert!(known.is_empty(), "failed claim leaked cached entries");
                }
            }
        }
    }

    #[test]
    fn corrupt_tail_does_not_advance_the_cached_offset() {
        let (_tmp, dir) = private_dir();
        let file = dir.join("route12-v1-2");
        let mut bytes = b"HrayR12\x01".to_vec();
        bytes.extend_from_slice(&200u64.to_be_bytes());
        bytes.extend_from_slice(&[1; 32]);
        bytes.extend_from_slice(&[1; 32]);
        std::fs::write(&file, &bytes).unwrap();
        set_mode(&file, 0o600);
        let mut seen = HashSet::new();
        for _ in 0..2 {
            assert!(matches!(
                claim_replay(&dir, 200, &mut seen, [2; 32], None),
                Err(ReplayError::DuplicateEntry)
            ));
            assert!(seen.is_empty());
        }
        bytes.truncate(48);
        std::fs::write(&file, bytes).unwrap();
        assert!(claim_replay(&dir, 200, &mut seen, [2; 32], None).unwrap());
        assert!(seen.contains(&[1; 32]));
    }
}
