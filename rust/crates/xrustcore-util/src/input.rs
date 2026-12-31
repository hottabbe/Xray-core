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
/// Unknown protobuf field, rejected by Lua. Generated locally; the download
/// limit applies to the body before this guard is added.
pub const GEODATA_LUA_GUARD: &[u8; 3] = b"\x12\x01\x00";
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

/// Permit the guard in addition to the size limit only when actually present.
/// For a full-size guarded asset, position the reader just after the guard.
pub fn open_geodata_file(path: impl AsRef<Path>) -> io::Result<(File, Metadata)> {
    let (mut file, meta) = open_limited_file(path, GEODATA_LIMIT + GEODATA_LUA_GUARD.len())?;
    if meta.len() > GEODATA_LIMIT as u64 {
        let mut prefix = [0; GEODATA_LUA_GUARD.len()];
        file.read_exact(&mut prefix)?;
        if &prefix != GEODATA_LUA_GUARD {
            return Err(oversized(GEODATA_LIMIT));
        }
    }
    Ok((file, meta))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maximum_geodata_body_excludes_only_the_lua_guard() {
        use std::io::{Seek, Write};
        let mut asset = tempfile::NamedTempFile::new().unwrap();
        asset.write_all(GEODATA_LUA_GUARD).unwrap();
        let size = (GEODATA_LIMIT + GEODATA_LUA_GUARD.len()) as u64;
        asset.as_file().set_len(size).unwrap();
        let (mut file, meta) = open_geodata_file(asset.path()).unwrap();
        assert_eq!(
            meta.len() - file.stream_position().unwrap(),
            GEODATA_LIMIT as u64
        );
        asset.as_file().set_len(size + 1).unwrap();
        assert!(open_geodata_file(asset.path()).is_err());
    }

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
