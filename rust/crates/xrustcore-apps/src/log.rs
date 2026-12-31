//! Instance-local access, diagnostic and DNS logging with synchronous writers.

mod mask;

use std::{
    fmt,
    fs::OpenOptions,
    io::{self, Write},
    path::PathBuf,
    sync::{Arc, Mutex},
};

pub use mask::{InvalidIpMask, IpMask};

/// Diagnostic severity. As a threshold, `None` also disables access and DNS.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub enum Level {
    Debug,
    Info,
    #[default]
    Warning,
    Error,
    None,
}

impl Level {
    pub fn allows(self, event: Self) -> bool {
        self != Self::None && event != Self::None && event >= self
    }
}

pub enum LogOutput {
    Disabled,
    Stdout,
    Stderr,
    File(PathBuf),
    Writer(Box<dyn Write + Send>),
}

pub enum DnsOutput {
    Disabled,
    Access,
    Separate(LogOutput),
}

pub struct LogConfig {
    pub level: Level,
    pub access: LogOutput,
    pub error: LogOutput,
    pub dns: DnsOutput,
    pub mask: IpMask,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: Level::default(),
            access: LogOutput::Disabled,
            error: LogOutput::Stdout,
            dns: DnsOutput::Disabled,
            mask: IpMask::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessStatus {
    Accepted,
    Rejected,
}

pub struct AccessRecord<'a> {
    pub from: &'a str,
    pub to: &'a str,
    pub status: AccessStatus,
    pub detour: Option<&'a str>,
    pub reason: Option<&'a str>,
    pub email: Option<&'a str>,
}

impl fmt::Display for AccessRecord<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = match self.status {
            AccessStatus::Accepted => "accepted",
            AccessStatus::Rejected => "rejected",
        };
        write!(f, "from {} {status} {}", self.from, self.to)?;
        if let Some(detour) = self.detour.filter(|value| !value.is_empty()) {
            write!(f, " [{detour}]")?;
        }
        if let Some(reason) = self.reason.filter(|value| !value.is_empty()) {
            write!(f, " {reason}")?;
        }
        if let Some(email) = self.email.filter(|value| !value.is_empty()) {
            write!(f, " email: {email}")?;
        }
        Ok(())
    }
}

type Writer = Arc<Mutex<Box<dyn Write + Send>>>;

impl LogOutput {
    fn open(self) -> io::Result<Option<Writer>> {
        let writer: Box<dyn Write + Send> = match self {
            Self::Disabled => return Ok(None),
            Self::Stdout => Box::new(io::stdout()),
            Self::Stderr => Box::new(io::stderr()),
            Self::File(path) => {
                let mut options = OpenOptions::new();
                options.create(true).append(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                Box::new(options.open(&path).map_err(|error| {
                    io::Error::new(error.kind(), format!("{}: {error}", path.display()))
                })?)
            }
            Self::Writer(writer) => writer,
        };
        Ok(Some(Arc::new(Mutex::new(writer))))
    }
}

/// A logger with independently configured sinks and no global registration.
/// Each write is serialized per sink and flushed before returning.
pub struct Logger {
    level: Level,
    access: Option<Writer>,
    error: Option<Writer>,
    dns: Option<Writer>,
    mask: IpMask,
}

impl Logger {
    pub fn new(config: LogConfig) -> io::Result<Self> {
        let (access, error, dns) = if config.level == Level::None {
            (None, None, None)
        } else {
            let access = config.access.open()?;
            let error = config.error.open()?;
            let dns = match config.dns {
                DnsOutput::Disabled => None,
                DnsOutput::Access => access.clone(),
                DnsOutput::Separate(output) => output.open()?,
            };
            (access, error, dns)
        };
        Ok(Self {
            level: config.level,
            access,
            error,
            dns,
            mask: config.mask,
        })
    }

    pub fn log(&self, level: Level, message: impl fmt::Display) -> io::Result<()> {
        if self.level.allows(level) {
            self.write(&self.error, format_args!("[{level:?}] {message}"))?;
        }
        Ok(())
    }

    pub fn access(&self, record: &AccessRecord<'_>) -> io::Result<()> {
        self.write(&self.access, record)
    }

    pub fn dns(&self, message: impl fmt::Display) -> io::Result<()> {
        self.write(&self.dns, message)
    }

    fn write(&self, sink: &Option<Writer>, message: impl fmt::Display) -> io::Result<()> {
        if let Some(sink) = sink {
            let mut line = message.to_string().replace(['\r', '\n'], " ");
            line.push('\n');
            let line = self.mask.mask_text(&line);
            let mut writer = sink
                .lock()
                .map_err(|_| io::Error::other("log writer poisoned"))?;
            writer.write_all(line.as_bytes())?;
            writer.flush()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{env, fs, time::SystemTime};

    use super::*;

    #[derive(Clone, Default)]
    struct Memory(Arc<Mutex<Vec<u8>>>);

    impl Write for Memory {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Memory {
        fn output(&self) -> LogOutput {
            LogOutput::Writer(Box::new(self.clone()))
        }

        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    #[test]
    fn level_matrix_filters_diagnostics_and_none_disables_every_sink() {
        let levels = [
            Level::Debug,
            Level::Info,
            Level::Warning,
            Level::Error,
            Level::None,
        ];
        for (threshold, level) in levels.into_iter().enumerate() {
            let memory = Memory::default();
            let logger = Logger::new(LogConfig {
                level,
                access: memory.output(),
                error: memory.output(),
                dns: DnsOutput::Access,
                ..LogConfig::default()
            })
            .unwrap();
            for event in levels {
                logger.log(event, "message").unwrap();
            }
            logger.dns("dns").unwrap();
            let mut expected = String::new();
            for event in levels.iter().take(4).skip(threshold) {
                expected.push_str(&format!("[{event:?}] message\n"));
            }
            if level != Level::None {
                expected.push_str("dns\n");
            }
            assert_eq!(memory.text(), expected);
        }
    }

    #[test]
    fn formats_and_masks_access_error_and_separate_dns_records() {
        let access = Memory::default();
        let error = Memory::default();
        let dns = Memory::default();
        let logger = Logger::new(LogConfig {
            access: access.output(),
            error: error.output(),
            dns: DnsOutput::Separate(dns.output()),
            mask: "half".parse().unwrap(),
            ..LogConfig::default()
        })
        .unwrap();
        logger
            .access(&AccessRecord {
                from: "tcp:192.0.2.3:4321",
                to: "tcp:example.org:443",
                status: AccessStatus::Accepted,
                detour: Some("in -> out"),
                reason: None,
                email: Some("user@example.org"),
            })
            .unwrap();
        logger
            .log(Level::Error, "at [2001:db8:1::1]:80\nretry")
            .unwrap();
        logger
            .dns("UDP:192.0.2.53:53 got answer: example.org. -> [192.0.2.3]")
            .unwrap();
        assert_eq!(
            access.text(),
            "from tcp:192.0.*.*:4321 accepted tcp:example.org:443 [in -> out] email: user@example.org\n"
        );
        assert_eq!(error.text(), "[Error] at [2001:db8::/32]:80 retry\n");
        assert_eq!(
            dns.text(),
            "UDP:192.0.*.*:53 got answer: example.org. -> [192.0.*.*]\n"
        );
    }

    #[test]
    fn file_output_is_append_only_and_invalid_paths_return_errors() {
        let unique = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = env::temp_dir().join(format!("xrustcore-log-{}-{unique}", std::process::id()));
        for message in ["first", "second"] {
            let logger = Logger::new(LogConfig {
                error: LogOutput::File(path.clone()),
                ..LogConfig::default()
            })
            .unwrap();
            logger.log(Level::Warning, message).unwrap();
        }
        let contents = fs::read_to_string(&path).unwrap();
        let invalid = Logger::new(LogConfig {
            error: LogOutput::File(path.join("not-a-directory")),
            ..LogConfig::default()
        });
        fs::remove_file(path).unwrap();
        assert!(invalid.is_err());
        assert_eq!(contents, "[Warning] first\n[Warning] second\n");
    }
}
