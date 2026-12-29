use std::{fmt, io, sync::RwLock};

use xrustcore_apps::log::{AccessRecord, Level, Logger};
use xrustcore_proto::xray::app::log::Config;

use crate::{SettingsResult, config::parse_log};

/// All active sessions share the current sinks. Reopen everything before
/// replacing any sink so a failed rotation leaves the previous logger usable.
#[derive(Default)]
pub(crate) struct RuntimeLogger {
    config: Option<Config>,
    current: RwLock<Option<Logger>>,
}

impl RuntimeLogger {
    pub(crate) fn new(config: Option<Config>) -> SettingsResult<Self> {
        if let Some(config) = &config {
            parse_log(config)?;
        }
        Ok(Self {
            config,
            current: RwLock::default(),
        })
    }

    fn open(&self) -> SettingsResult<Logger> {
        let config = self.config.as_ref().map(parse_log).transpose()?;
        Ok(Logger::new(config.unwrap_or_default())
            .map_err(|error| format!("could not open log: {error}"))?)
    }

    pub(crate) fn start(&self) -> SettingsResult<()> {
        let logger = self.open()?;
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Some(logger);
        Ok(())
    }

    pub(crate) fn restart(&self) -> SettingsResult<()> {
        let logger = self.open()?;
        let mut current = self.current.write().unwrap_or_else(|e| e.into_inner());
        *current.as_mut().ok_or("logger is stopped")? = logger;
        Ok(())
    }

    pub(crate) fn close(&self) {
        self.current
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .take();
    }

    pub(crate) fn log(&self, level: Level, message: impl fmt::Display) -> io::Result<()> {
        let current = self.current.read().unwrap_or_else(|e| e.into_inner());
        current
            .as_ref()
            .map_or(Ok(()), |log| log.log(level, message))
    }

    pub(crate) fn access(&self, record: &AccessRecord<'_>) -> io::Result<()> {
        let current = self.current.read().unwrap_or_else(|e| e.into_inner());
        current.as_ref().map_or(Ok(()), |log| log.access(record))
    }
}
