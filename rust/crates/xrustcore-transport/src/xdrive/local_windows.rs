use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use tokio::{
    task::spawn_blocking,
    time::{Instant, sleep},
};
use xrustcore_core::async_trait;

use super::{MAX_ENTRIES, Result, Storage, random_id, safe_name};

const FILE_SHARE_READ_WRITE: u32 = 0x0000_0003;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_SHARING_VIOLATION: i32 = 32;
const TEMP_PREFIX: &str = ".xdrive-tmp-";

pub(super) struct Local(Arc<PathBuf>);

async fn retry<T: Send + 'static>(
    op: impl Fn() -> io::Result<T> + Send + Sync + 'static,
) -> Result<T> {
    let op = Arc::new(op);
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut delay = Duration::from_millis(1);
    loop {
        let run = op.clone();
        match spawn_blocking(move || run()).await? {
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(ERROR_SHARING_VIOLATION | ERROR_ACCESS_DENIED)
                ) && Instant::now() + delay <= deadline =>
            {
                sleep(delay).await;
                delay = (delay * 2).min(Duration::from_millis(100));
            }
            result => return Ok(result?),
        }
    }
}

fn missing<T: Default>(result: io::Result<T>) -> io::Result<T> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(T::default()),
        other => other,
    }
}

// Inspect each directory without following reparse points. Hold the handles
// without FILE_SHARE_DELETE so a directory cannot be renamed out from under
// the path operations that use it.
fn directories(path: &Path, create: bool) -> io::Result<Vec<File>> {
    let ancestors: Vec<_> = path.ancestors().collect();
    let mut held = Vec::with_capacity(ancestors.len());
    for path in ancestors.into_iter().rev() {
        let open = || {
            OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ_WRITE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
                .open(path)
        };
        let file = match open() {
            Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                match fs::create_dir(path) {
                    Ok(()) => (),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                    Err(error) => return Err(error),
                }
                open()?
            }
            result => result?,
        };
        let meta = file.metadata()?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid XDrive directory",
            ));
        }
        held.push(file);
    }
    Ok(held)
}

impl Local {
    pub(super) async fn open(root: String) -> Result<Self> {
        let root = std::path::absolute(root)?;
        retry(move || {
            directories(&root, true)?;
            Ok(Self(Arc::new(root.clone())))
        })
        .await
    }

    async fn run<T: Send + 'static>(
        &self,
        key: &str,
        op: impl Fn(&Path) -> io::Result<T> + Send + Sync + 'static,
    ) -> Result<T> {
        if !key.split('/').all(safe_name) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }
        let mut path = self.0.as_ref().clone();
        path.extend(key.split('/'));
        retry(move || op(&path)).await
    }
}

fn parent(path: &Path) -> io::Result<&Path> {
    path.parent().ok_or(io::ErrorKind::InvalidInput.into())
}

// Sweep only streams/<id> and its two WAL directions, as on Unix. A
// directory junction or symlink is removed as an entry, never traversed.
fn remove(path: &Path, depth: u8) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return fs::remove_file(path);
    }
    if depth > 0 && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        let _held = directories(path, false)?;
        for entry in fs::read_dir(path)?.take(MAX_ENTRIES) {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| safe_name(name) || name.starts_with(TEMP_PREFIX))
            {
                missing(remove(&entry.path(), depth - 1))?;
            }
        }
    }
    fs::remove_dir(path)
}

#[async_trait]
impl Storage for Local {
    async fn put(&self, name: &str, data: Bytes) -> Result<()> {
        self.run(name, move |path| {
            let dir = parent(path)?;
            let _held = directories(dir, true)?;
            let tmp = dir.join(format!("{TEMP_PREFIX}{}", random_id()?));
            let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            let result = file.write_all(&data);
            drop(file);
            let result = result.and_then(|()| fs::rename(&tmp, path));
            if result.is_err() {
                let _ = fs::remove_file(&tmp);
            }
            result
        })
        .await
    }

    async fn get(&self, name: &str, limit: usize) -> Result<Option<Bytes>> {
        self.run(name, move |path| {
            missing((|| {
                let _held = directories(parent(path)?, false)?;
                let file = OpenOptions::new()
                    .read(true)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
                    .open(path)?;
                let meta = file.metadata()?;
                if !meta.is_file()
                    || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                    || meta.len() > limit as u64
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid XDrive object",
                    ));
                }
                let mut data = Vec::with_capacity(meta.len() as usize);
                file.take((limit as u64).saturating_add(1))
                    .read_to_end(&mut data)?;
                if data.len() > limit {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                Ok(Some(data.into()))
            })())
        })
        .await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.run(prefix, |path| {
            missing((|| {
                let _held = directories(path, false)?;
                let mut entries = Vec::new();
                for entry in fs::read_dir(path)? {
                    if let Some(name) = entry?.file_name().to_str()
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
            })())
        })
        .await
    }

    async fn delete(&self, name: &str) -> Result<()> {
        let depth = if name
            .strip_prefix("streams/")
            .is_some_and(|id| !id.contains('/'))
        {
            2
        } else {
            0
        };
        self.run(name, move |path| {
            missing((|| {
                let _held = directories(parent(path)?, false)?;
                remove(path, depth)
            })())
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    #[tokio::test]
    async fn windows_local_retries_locked_reads_and_atomic_replacement() {
        let root = tempfile::tempdir().unwrap();
        let local = Local::open(root.path().join("test store 雪").to_str().unwrap().into())
            .await
            .unwrap();
        let key = "streams/abc/c2s/000000000.seg";
        local.put(key, Bytes::from_static(b"first")).await.unwrap();

        let lock = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(local.0.join(key))
            .unwrap();
        let read = local.get(key, 16);
        tokio::pin!(read);
        assert!(timeout(Duration::from_millis(40), &mut read).await.is_err());
        drop(lock);
        assert_eq!(read.await.unwrap().unwrap(), "first");

        let lock = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ_WRITE)
            .open(local.0.join(key))
            .unwrap();
        let write = local.put(key, Bytes::from_static(b"second"));
        tokio::pin!(write);
        assert!(
            timeout(Duration::from_millis(40), &mut write)
                .await
                .is_err()
        );
        assert_eq!(local.get(key, 16).await.unwrap().unwrap(), "first");
        drop(lock);
        write.await.unwrap();
        assert_eq!(local.get(key, 16).await.unwrap().unwrap(), "second");
        assert!(local.get(key, 5).await.is_err());
        assert_eq!(
            local.list("streams/abc/c2s").await.unwrap(),
            ["000000000.seg"]
        );
        assert_eq!(
            fs::read_dir(local.0.join("streams/abc/c2s"))
                .unwrap()
                .count(),
            1
        );
        assert!(local.get("streams/abc/../abc", 16).await.is_err());
        assert!(local.get("streams/CON", 16).await.is_err());
        local.delete("streams/abc").await.unwrap();
        assert!(local.list("streams").await.unwrap().is_empty());
        assert!(local.get(key, 16).await.unwrap().is_none());
    }
}
