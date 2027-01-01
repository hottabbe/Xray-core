use std::{
    fmt, io,
    sync::{Arc, RwLock, mpsc},
    thread,
};

use xrustcore_apps::log::{AccessRecord, DnsOutput, Level, LogOutput, Logger};
use xrustcore_dns::{DnsEvent, DnsEventSink};
use xrustcore_proto::xray::app::log::Config;

use crate::{SettingsResult, config::parse_log};

/// All active sessions share the current sinks. Reopen everything before
/// replacing any sink so a failed rotation leaves the previous logger usable.
#[derive(Default)]
pub(crate) struct RuntimeLogger {
    config: Option<Config>,
    current: Arc<RwLock<Option<Logger>>>,
    info_enabled: bool,
    debug_enabled: bool,
    access_enabled: bool,
    dns_enabled: bool,
    dns_writer: RwLock<Option<DnsWriter>>,
}

struct DnsWriter {
    queue: mpsc::SyncSender<DnsEvent>,
    task: thread::JoinHandle<()>,
}

impl RuntimeLogger {
    pub(crate) fn new(config: Option<Config>) -> SettingsResult<Self> {
        let parsed = config.as_ref().map(parse_log).transpose()?;
        let info_enabled = parsed.as_ref().is_some_and(|log| {
            log.level.allows(Level::Info) && !matches!(log.error, LogOutput::Disabled)
        });
        let debug_enabled = parsed.as_ref().is_some_and(|log| {
            log.level.allows(Level::Debug) && !matches!(log.error, LogOutput::Disabled)
        });
        let access_enabled = parsed.as_ref().is_some_and(|log| {
            log.level != Level::None && !matches!(log.access, LogOutput::Disabled)
        });
        let dns_enabled = parsed.as_ref().is_some_and(|log| {
            log.level != Level::None
                && match log.dns {
                    DnsOutput::Disabled | DnsOutput::Separate(LogOutput::Disabled) => false,
                    DnsOutput::Access => access_enabled,
                    DnsOutput::Separate(_) => true,
                }
        });
        Ok(Self {
            config,
            current: Arc::default(),
            info_enabled,
            debug_enabled,
            access_enabled,
            dns_enabled,
            dns_writer: RwLock::default(),
        })
    }

    pub(crate) fn info_enabled(&self) -> bool {
        self.info_enabled
    }

    pub(crate) fn debug_enabled(&self) -> bool {
        self.debug_enabled
    }

    pub(crate) fn access_enabled(&self) -> bool {
        self.access_enabled
    }

    fn open(&self) -> SettingsResult<Logger> {
        let config = self.config.as_ref().map(parse_log).transpose()?;
        Ok(Logger::new(config.unwrap_or_default())
            .map_err(|error| format!("could not open log: {error}"))?)
    }

    pub(crate) fn start(&self) -> SettingsResult<()> {
        let logger = self.open()?;
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Some(logger);
        if self.dns_enabled {
            let (queue, events) = mpsc::sync_channel::<DnsEvent>(256);
            let current = self.current.clone();
            let task = thread::Builder::new()
                .name("xrust-dns-log".into())
                .spawn(move || {
                    while let Ok(event) = events.recv() {
                        if let Some(logger) =
                            current.read().unwrap_or_else(|e| e.into_inner()).as_ref()
                        {
                            let _ = logger.dns(event);
                        }
                    }
                })?;
            *self.dns_writer.write().unwrap_or_else(|e| e.into_inner()) =
                Some(DnsWriter { queue, task });
        }
        Ok(())
    }

    /// Open and immediately close the configured sinks without touching the
    /// active logger, matching construction-time validation side effects.
    pub(crate) fn validate(&self) -> SettingsResult<()> {
        let _logger = self.open()?;
        Ok(())
    }

    pub(crate) fn restart(&self) -> SettingsResult<()> {
        let logger = self.open()?;
        let mut current = self.current.write().unwrap_or_else(|e| e.into_inner());
        *current.as_mut().ok_or("logger is stopped")? = logger;
        Ok(())
    }

    pub(crate) async fn close(&self) {
        let writer = self
            .dns_writer
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(DnsWriter { queue, task }) = writer {
            drop(queue);
            let _ = tokio::task::spawn_blocking(move || task.join()).await;
        }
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

    pub(crate) fn dns_event_sink(self: &Arc<Self>) -> Option<DnsEventSink> {
        self.dns_enabled.then(|| {
            let logger = Arc::downgrade(self);
            DnsEventSink::new(move |event| {
                if let Some(logger) = logger.upgrade() {
                    logger.dns(event);
                }
            })
        })
    }

    pub(crate) fn dns(&self, event: DnsEvent) {
        // DNS never waits for a slow writer or for queue space.
        if let Ok(writer) = self.dns_writer.try_read()
            && let Some(writer) = writer.as_ref()
        {
            let _ = writer.queue.try_send(event);
        }
    }
}
