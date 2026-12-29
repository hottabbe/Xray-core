//! Observe complete HTTP/2 frames for the two timers that cannot be driven
//! by HTTP request/response events. Hyper still owns parsing and validation.

use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tokio::time::timeout;

/// One direction, starting at the first server SETTINGS. Neither payloads
/// nor the client preface pass into the header buffer.
#[derive(Default)]
pub(super) struct Frames {
    header: [u8; 9],
    filled: usize,
    remaining: usize,
}

impl Frames {
    pub(super) fn inspect(&mut self, mut bytes: &[u8], mut complete: impl FnMut(&[u8; 9])) {
        while !bytes.is_empty() {
            if self.filled < 9 {
                let take = bytes.len().min(9 - self.filled);
                self.header[self.filled..self.filled + take].copy_from_slice(&bytes[..take]);
                self.filled += take;
                bytes = &bytes[take..];
                if self.filled < 9 {
                    return;
                }
                let [a, b, c, ..] = self.header;
                self.remaining = u32::from_be_bytes([0, a, b, c]) as usize;
            }
            let skip = bytes.len().min(self.remaining);
            self.remaining -= skip;
            bytes = &bytes[skip..];
            if self.remaining == 0 {
                complete(&self.header);
                self.filled = 0;
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Progress(AtomicUsize);

impl Progress {
    pub(super) fn received(&self, header: &[u8; 9]) {
        // DATA, HEADERS, RST_STREAM and WINDOW_UPDATE, including connection
        // credit. SETTINGS and keepalive PINGs do not renew this deadline.
        if matches!(header[3], 0 | 1 | 3 | 8) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) async fn wait<T>(
        &self,
        delay: Duration,
        response: impl Future<Output = T>,
    ) -> Option<T> {
        tokio::pin!(response);
        let mut epoch = self.0.load(Ordering::Relaxed);
        loop {
            if let Ok(result) = timeout(delay, &mut response).await {
                return Some(result);
            }
            let next = self.0.load(Ordering::Relaxed);
            if epoch == next {
                return None;
            }
            epoch = next;
        }
    }
}
