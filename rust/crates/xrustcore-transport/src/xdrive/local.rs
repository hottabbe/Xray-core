//! All operations below remoteFolder are relative to held directory handles.
//! Never validate a path and then reopen it by its absolute name.

use std::{
    fs::File,
    io::{self, Read, Write},
    path::{Component, Path},
    sync::Arc,
};

use bytes::Bytes;
use rustix::{
    fs::{AtFlags, CWD, Dir, Mode, OFlags, mkdirat, openat, renameat, unlinkat},
    io::Errno,
};
use tokio::task::spawn_blocking;
use xrustcore_core::async_trait;

use super::{MAX_ENTRIES, Result, Storage, random_id, safe_name};

const DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

pub(super) struct Local(Arc<File>);

fn walk(mut dir: File, path: &Path, create: bool) -> io::Result<File> {
    for component in path.components() {
        let Component::Normal(part) = component else {
            if matches!(component, Component::RootDir | Component::CurDir) {
                continue;
            }
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let open = || openat(&dir, part, DIR, Mode::empty());
        dir = match open() {
            Err(Errno::NOENT) if create => {
                match mkdirat(&dir, part, Mode::RWXU) {
                    Ok(()) | Err(Errno::EXIST) => (),
                    Err(e) => return Err(e.into()),
                }
                open()?
            }
            r => r?,
        }
        .into();
    }
    Ok(dir)
}

fn parent(root: File, name: &str, create: bool) -> io::Result<(File, &str)> {
    let (path, leaf) = name.rsplit_once('/').ok_or(io::ErrorKind::InvalidInput)?;
    Ok((walk(root, Path::new(path), create)?, leaf))
}

impl Local {
    pub(super) async fn open(root: String) -> Result<Self> {
        Ok(spawn_blocking(move || {
            let path = Path::new(&root);
            let start = if path.is_absolute() { "/" } else { "." };
            let dir = openat(CWD, start, DIR, Mode::empty())?;
            walk(dir.into(), path, true).map(|d| Self(Arc::new(d)))
        })
        .await??)
    }

    async fn run<T: Send + 'static>(
        &self,
        key: &str,
        op: impl FnOnce(File, &str) -> io::Result<T> + Send + 'static,
    ) -> Result<T> {
        if !key.split('/').all(safe_name) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }
        let (root, key) = (self.0.clone(), key.to_owned());
        Ok(spawn_blocking(move || op(root.try_clone()?, &key)).await??)
    }
}

fn missing<T: Default>(r: io::Result<T>) -> io::Result<T> {
    match r {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(T::default()),
        other => other,
    }
}

// Only descend into streams/<id> and its two WAL directions. A symlink
// encountered during GC can be unlinked but never followed.
fn remove(parent: &File, leaf: &str, depth: u8) -> io::Result<()> {
    if depth > 0 {
        match openat(parent, leaf, DIR, Mode::empty()) {
            Ok(dir) => {
                let dir = File::from(dir);
                for entry in Dir::read_from(&dir)?.take(MAX_ENTRIES) {
                    let entry = entry?;
                    let Ok(name) = entry.file_name().to_str() else {
                        continue;
                    };
                    if safe_name(name) || name.starts_with(".xdrive-tmp-") {
                        missing(remove(&dir, name, depth - 1))?;
                    }
                }
                return Ok(unlinkat(parent, leaf, AtFlags::REMOVEDIR)?);
            }
            Err(Errno::NOTDIR | Errno::LOOP) => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(unlinkat(parent, leaf, AtFlags::empty())?)
}

#[async_trait]
impl Storage for Local {
    async fn put(&self, name: &str, data: Bytes) -> Result<()> {
        self.run(name, move |root, name| {
            let (dir, leaf) = parent(root, name, true)?;
            let tmp = format!(".xdrive-tmp-{}", random_id()?);
            let flags = OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC;
            let mut file = File::from(openat(&dir, tmp.as_str(), flags, Mode::RUSR | Mode::WUSR)?);
            let result = file.write_all(&data).and_then(|()| {
                drop(file);
                Ok(renameat(&dir, tmp.as_str(), &dir, leaf)?)
            });
            if result.is_err() {
                let _ = unlinkat(&dir, tmp.as_str(), AtFlags::empty());
            }
            result
        })
        .await
    }

    async fn get(&self, name: &str, limit: usize) -> Result<Option<Bytes>> {
        self.run(name, move |root, name| {
            let open = || -> io::Result<Option<File>> {
                let (dir, leaf) = parent(root, name, false)?;
                let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
                Ok(Some(openat(&dir, leaf, flags, Mode::empty())?.into()))
            };
            let Some(file) = missing(open())? else {
                return Ok(None);
            };
            let meta = file.metadata()?;
            if !meta.is_file() || meta.len() > limit as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid XDrive object",
                ));
            }
            let mut data = Vec::with_capacity(meta.len() as usize);
            file.take(limit as u64 + 1).read_to_end(&mut data)?;
            if data.len() > limit {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(Some(data.into()))
        })
        .await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.run(prefix, |root, prefix| {
            let Some(dir) = missing(walk(root, Path::new(prefix), false).map(Some))? else {
                return Ok(Vec::new());
            };
            let mut entries = Vec::new();
            for entry in Dir::read_from(&dir)? {
                let entry = entry?;
                if let Ok(name) = entry.file_name().to_str()
                    && safe_name(name)
                {
                    if entries.len() == MAX_ENTRIES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "too many XDrive objects",
                        ));
                    }
                    entries.push(name.to_owned());
                }
            }
            entries.sort_unstable();
            Ok(entries)
        })
        .await
    }

    async fn delete(&self, name: &str) -> Result<()> {
        self.run(name, |root, name| {
            let Some((dir, leaf)) = missing(parent(root, name, false).map(Some))? else {
                return Ok(());
            };
            let session = name.strip_prefix("streams/") == Some(leaf);
            missing(remove(&dir, leaf, if session { 2 } else { 0 }))
        })
        .await
    }
}
