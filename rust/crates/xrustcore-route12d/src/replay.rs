//! Replay journal compatible with Go `tools/route12d/replay_linux.go`.
//!
//! Three slots rotate every 30-second bucket. Each file is 16-byte header
//! (`HrayR12\x01` + big-endian bucket) followed by 32-byte SHA-256 digests.
//! An advisory `flock` serializes processes; file permissions and ownership
//! are validated on every claim.

use std::collections::HashSet;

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

    use super::{HashSet, ReplayError};

    const MAGIC: &[u8; 8] = b"HrayR12\x01";
    const HEADER_SIZE: u64 = 16;
    const SLOTS: i64 = 3;
    const DIGEST_SIZE: usize = 32;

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
            .custom_flags(OFlags::NOFOLLOW.bits() as i32);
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
        let mut pos = offset;
        let mut buf = [0u8; 8192];
        while pos < size {
            let remaining = (size - pos) as usize;
            let chunk_len = remaining.min(buf.len());
            let chunk = &mut buf[..chunk_len];
            f.read_exact_at(chunk, pos)?;
            for digest in chunk.as_chunks::<DIGEST_SIZE>().0 {
                if !known.insert(*digest) {
                    return Err(ReplayError::DuplicateEntry);
                }
                pos += DIGEST_SIZE as u64;
            }
        }
        if known.contains(&sum) {
            return Ok(false);
        }
        f.write_all_at(&sum, size)?;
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
}
