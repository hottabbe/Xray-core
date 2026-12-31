//! Size limits for local configuration and assets.

use std::{
    fs::{self, File, Metadata},
    io::{self, Read},
    path::Path,
};

/// Per-source configuration limit, including protobuf and stdin.
pub const CONFIG_LIMIT: usize = 32 * 1024 * 1024;
/// Per-file geodata limit, allowing large combined GeoIP/geosite databases.
pub const GEODATA_LIMIT: usize = 256 * 1024 * 1024;
/// Per-file TLS certificate chain or private key limit.
pub const TLS_MATERIAL_LIMIT: usize = 4 * 1024 * 1024;

fn oversized(limit: usize) -> io::Error {
    io::Error::other(format!("input exceeds {limit} bytes"))
}

/// Read no more than `limit` bytes plus one byte to detect overflow.
pub fn read_limited(reader: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(oversized(limit));
    }
    Ok(bytes)
}

fn check_file(meta: &Metadata, limit: usize) -> io::Result<()> {
    if meta.is_dir() {
        return Err(io::Error::from(io::ErrorKind::IsADirectory));
    }
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file",
        ));
    }
    if meta.len() > limit as u64 {
        return Err(oversized(limit));
    }
    Ok(())
}

/// Open a regular file, following symlinks, and verify its type and size.
pub fn open_limited_file(path: impl AsRef<Path>, limit: usize) -> io::Result<(File, Metadata)> {
    let path = path.as_ref();
    check_file(&fs::metadata(path)?, limit)?;
    // O_NONBLOCK prevents waiting on a FIFO swapped in between stat and open.
    // It has no effect on regular files.
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        File::from(open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )?)
    };
    #[cfg(not(unix))]
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    check_file(&metadata, limit)?;
    Ok((file, metadata))
}

/// Read a regular file with checks before opening, on the open handle, and
/// during reading (in case it grows or reports an inaccurate size).
pub fn read_limited_file(path: impl AsRef<Path>, limit: usize) -> io::Result<Vec<u8>> {
    let (file, _) = open_limited_file(path, limit)?;
    read_limited(file, limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_size_on_disk_and_when_reading() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("input");
        fs::write(&path, "test").unwrap();
        assert_eq!(read_limited_file(&path, 4).unwrap(), b"test");
        let (file, _) = open_limited_file(&path, 4).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(5)
            .unwrap();
        assert_eq!(
            read_limited(file, 4).unwrap_err().to_string(),
            "input exceeds 4 bytes"
        );
        assert_eq!(
            read_limited_file(&path, 4).unwrap_err().to_string(),
            "input exceeds 4 bytes"
        );
    }

    #[cfg(unix)]
    #[test]
    fn follows_symlinks_to_regular_files_and_rejects_fifos() {
        use rustix::fs::{CWD, Mode, mkfifoat};
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("regular");
        let link = directory.path().join("symlink");
        fs::write(&target, b"{}").unwrap();
        symlink(&target, &link).unwrap();
        assert_eq!(read_limited_file(&link, 2).unwrap(), b"{}");

        let fifo = directory.path().join("fifo");
        mkfifoat(CWD, &fifo, Mode::RUSR | Mode::WUSR).unwrap();
        assert_eq!(
            read_limited_file(&fifo, 2).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
