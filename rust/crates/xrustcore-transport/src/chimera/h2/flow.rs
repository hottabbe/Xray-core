//! Credit is issued for bytes read by the application, not for bytes
//! deframed by h2. Keep the two scopes separate, including on cancellation.
use std::collections::HashMap;

use super::{Profile, RESET, frame, hpack::Summary, update};

struct Window {
    available: usize,
    pending: usize,
    unread: usize,
    threshold: usize,
    closed: bool,
}

impl Window {
    fn new(size: usize, profile: Profile) -> Self {
        Self {
            available: size,
            pending: 0,
            unread: 0,
            threshold: match profile {
                Profile::Server => 4096,
                Profile::Client { route: true } => size / 2,
                Profile::Client { route: false } => 2 << 20,
            },
            closed: false,
        }
    }

    fn debit(&mut self, n: usize) {
        self.available -= n;
        self.unread += n;
    }

    fn refund(&mut self, n: usize, out: &mut Vec<u8>, id: u32) {
        self.unread -= n;
        self.pending += n;
        // xnet/http2/chimera/flow.go: refresh early if the update
        // would at least double the remaining window.
        if !self.closed
            && self.pending != 0
            && (self.pending >= self.threshold || self.pending >= self.available)
        {
            update(out, id, self.pending as u32);
            self.available += self.pending;
            self.pending = 0;
        }
    }
}

struct Stream {
    credit: Window,
    head: bool,
    past_headers: bool,
    failed: bool,
}

pub(super) struct Flow {
    profile: Profile,
    conn: Window,
    streams: HashMap<u32, Stream>,
    pub(super) updates: Vec<u8>,
}

impl Flow {
    pub(super) fn new(profile: Profile) -> Self {
        Self {
            profile,
            conn: Window::new(profile.connection(), profile),
            streams: HashMap::new(),
            updates: Vec::new(),
        }
    }

    pub(super) fn open(&mut self, id: u32, head: bool) -> bool {
        if self.streams.len() >= 512 {
            return false;
        }
        self.streams.insert(
            id,
            Stream {
                credit: Window::new(self.profile.stream(), self.profile),
                head,
                past_headers: self.profile == Profile::Server,
                failed: false,
            },
        );
        true
    }

    pub(super) fn end(&mut self, id: u32) {
        if let Some(window) = self.streams.get_mut(&id) {
            window.credit.closed = true;
        }
    }

    pub(super) fn headers(&mut self, id: u32, block: Summary, limit: u32) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        if stream.past_headers
            && block.end
            && (block.invalid_trailer || block.size > limit as usize)
        {
            // h2 consumes the entire block to keep its HPACK table in sync.
            // Its public trailers API would silently lose both conditions.
            stream.failed = true;
            frame(&mut self.updates, RESET, 0, id, &1u32.to_be_bytes());
        }
        stream.past_headers |= !block.informational;
        stream.credit.closed |= block.end;
    }

    pub(super) fn failed(&self, id: u32) -> bool {
        self.streams.get(&id).is_some_and(|s| s.failed)
    }

    pub(super) fn check_data(&mut self, id: u32, size: usize) -> Option<u32> {
        let stream = self.streams.get_mut(&id)?;
        let code = if stream.credit.closed {
            5
        } else if !stream.past_headers || (stream.head && size > 0) {
            1
        } else {
            return None;
        };
        stream.failed = true;
        stream.credit.closed = true;
        Some(code)
    }

    pub(super) fn data(&mut self, id: u32, length: usize, padding: usize, end: bool) -> bool {
        if self.conn.available < length || length < padding {
            return false;
        }
        let Some(stream) = self
            .streams
            .get_mut(&id)
            .map(|s| &mut s.credit)
            .filter(|s| !s.closed)
        else {
            // In-flight DATA after reset consumes only connection credit.
            self.conn.debit(length);
            self.conn.refund(length, &mut self.updates, 0);
            return true;
        };
        if stream.available < length {
            return false;
        }
        self.conn.debit(length);
        stream.debit(length);
        if length != 0 {
            // Both Go readers call inflow.add even with zero padding:
            // a smaller window may now justify flushing previous reads.
            // net/http handles padding before endStream, whereas xnet
            // suppresses stream credit on the final response DATA.
            self.conn.refund(padding, &mut self.updates, 0);
            stream.closed = end && self.profile != Profile::Server;
            stream.refund(padding, &mut self.updates, id);
        }
        stream.closed = end;
        true
    }

    pub(super) fn consume(&mut self, id: u32, n: usize) {
        if let Some(stream) = self.streams.get_mut(&id) {
            let n = n.min(stream.credit.unread);
            self.conn.refund(n, &mut self.updates, 0);
            stream.credit.refund(n, &mut self.updates, id);
        }
    }

    pub(super) fn close(&mut self, id: u32) {
        if let Some(stream) = self.streams.remove(&id)
            && stream.credit.unread != 0
        {
            self.conn.refund(stream.credit.unread, &mut self.updates, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_thresholds_double_rule_and_closed_stream_refund() {
        let mib = 1 << 20;
        for (profile, conn, stream) in [
            (Profile::Client { route: true }, 15 * mib / 2, 3 * mib),
            (Profile::Client { route: false }, 2 * mib, 2 * mib),
            (Profile::Server, 4096, 4096),
        ] {
            let mut f = Flow::new(profile);
            f.open(1, false);
            assert!(f.data(1, stream, 0, false));
            f.consume(1, stream - 1);
            assert!(f.updates.is_empty());
            f.consume(1, 1);
            let mut expected = Vec::new();
            if stream == conn {
                update(&mut expected, 0, conn as u32);
            }
            update(&mut expected, 1, stream as u32);
            assert_eq!(f.updates, expected);
            f.updates.clear();
            assert!(!f.data(1, profile.stream() + 1, 0, false));
            assert!(f.data(1, profile.stream() - 3, 0, false));
            f.consume(1, 3);
            assert_eq!(f.updates, [0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 3]);
            f.close(1);
            assert_eq!(f.conn.unread, 0);
        }
        let mut f = Flow::new(Profile::Client { route: true });
        for id in [1, 3, 5] {
            f.open(id, false);
            assert!(f.data(id, 2 * mib, 0, false));
            f.consume(id, 2 * mib);
        }
        assert!(f.updates.is_empty());
        assert!(f.data(1, 3 * mib / 2, 9, true));
        f.close(1);
        assert_eq!(f.updates, [0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 120, 0, 0]);
    }
}
