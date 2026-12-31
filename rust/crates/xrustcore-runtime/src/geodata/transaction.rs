use std::{
    fs, io,
    path::{Path, PathBuf},
};

use tempfile::{NamedTempFile, TempPath};
use xrustcore_apps::log::Level;
use xrustcore_geodata::GeoRegistry;

use crate::{SettingsResult, log::RuntimeLogger};

pub(super) struct Stage {
    pub target: PathBuf,
    pub temp: TempPath,
}

pub(super) fn temp_file(target: &Path, suffix: &str) -> io::Result<NamedTempFile> {
    let name = target
        .file_name()
        .ok_or_else(|| io::Error::other("missing asset file name"))?;
    tempfile::Builder::new()
        .prefix(&format!(".{}.", name.to_string_lossy()))
        .suffix(suffix)
        .tempfile_in(target.parent().unwrap_or(Path::new(".")))
}

struct Swap {
    target: PathBuf,
    backup: Option<PathBuf>,
}

fn swap(stage: Stage, swaps: &mut Vec<Swap>) -> SettingsResult<()> {
    let Stage { target, temp } = stage;
    // Disarm deletion *before* moving the original: no fallible cleanup
    // operation may unlink the only remaining copy.
    let backup = temp_file(&target, ".bak")?.into_temp_path().keep()?;
    let backup = match fs::rename(&target, &backup) {
        Ok(()) => Some(backup),
        Err(e) => {
            remove(&backup)?;
            if e.kind() != io::ErrorKind::NotFound {
                return Err(e.into());
            }
            None
        }
    };
    // Include this item in rollback even if the second rename fails.
    swaps.push(Swap {
        target: target.clone(),
        backup,
    });
    temp.persist(&target)?;
    Ok(())
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

pub(super) fn apply(
    stages: Vec<Stage>,
    registry: &GeoRegistry,
    logger: &RuntimeLogger,
) -> SettingsResult<()> {
    let mut reload = registry.begin_reload();
    let mut swaps = Vec::new();
    let result = stages.into_iter().try_for_each(|stage| swap(stage, &mut swaps))
        .and_then(|()| {
            reload.publish().inspect_err(|error| {
                if !swaps.is_empty() {
                    let _ = logger.log(Level::Error, format_args!(
                        "failed to reload geodata after downloading assets, rolling back: {error}"));
                }
            })?;
            Ok(())
        });
    let mut errors = Vec::new();
    if let Err(error) = result {
        errors.push(error.to_string());
        for swap in swaps.into_iter().rev() {
            let restored = match swap.backup {
                Some(backup) => fs::rename(&backup, &swap.target),
                None => remove(&swap.target),
            };
            if let Err(e) = restored {
                errors.push(format!("failed to restore {:?}: {e}", swap.target));
            }
        }
    } else {
        for backup in swaps.into_iter().filter_map(|s| s.backup) {
            if let Err(error) = remove(&backup) {
                errors.push(format!("failed to remove {backup:?}: {error}"));
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; ").into())
    }
}
