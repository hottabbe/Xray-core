//! Go-compatible TLS master secret logging (`tls.masterKeyLog`).

use std::{
    fs::{File, OpenOptions},
    io::Write,
    sync::{Arc, Mutex},
};

use rustls::KeyLog;

#[derive(Debug)]
struct FileKeyLog {
    file: Mutex<File>,
}

impl KeyLog for FileKeyLog {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        let mut file = match self.file.lock() {
            Ok(file) => file,
            Err(poisoned) => poisoned.into_inner(),
        };
        // NSS key log format used by Go's tls.Config.KeyLogWriter.
        let mut line =
            String::with_capacity(label.len() + 2 + client_random.len() * 2 + secret.len() * 2 + 2);
        line.push_str(label);
        line.push(' ');
        push_hex(&mut line, client_random);
        line.push(' ');
        push_hex(&mut line, secret);
        line.push('\n');
        let _ = file.write_all(line.as_bytes());
        let _ = file.flush();
    }
}

fn push_hex(output: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    output.reserve(bytes.len() * 2);
    for &byte in bytes {
        output.push(HEX[usize::from(byte >> 4)] as char);
        output.push(HEX[usize::from(byte & 0x0f)] as char);
    }
}

/// Opens the configured key log for append, matching Go's
/// `os.OpenFile(path, O_CREATE|O_RDWR|O_APPEND, 0600)`.
///
/// Empty, `"none"` and unopenable paths yield `None`; Go logs the open failure
/// and continues without a key log rather than failing the TLS configuration.
pub(super) fn open(path: &str) -> Option<Arc<dyn KeyLog>> {
    if path.is_empty() || path == "none" {
        return None;
    }
    let mut options = OpenOptions::new();
    options.create(true).read(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path).ok()?;
    Some(Arc::new(FileKeyLog {
        file: Mutex::new(file),
    }))
}
