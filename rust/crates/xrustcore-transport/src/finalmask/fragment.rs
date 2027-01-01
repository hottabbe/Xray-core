use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf},
    task::JoinHandle,
};

use super::{
    BoxStream, InvalidMask, StreamAddr, TransportError, between, delay, proto::fragment::Config,
    range,
};
use crate::AsyncStream;

pub(super) struct Plan(Config);

impl Plan {
    pub(super) fn new(c: Config) -> Result<Self, TransportError> {
        range(c.packets_from, c.packets_to, i64::MAX)?;
        range(c.max_split_min, c.max_split_max, i32::MAX.into())?;
        if c.packets_from == 0 && c.packets_to > 1 || c.lengths_min.last() == Some(&0) {
            return Err(InvalidMask("invalid fragment packets or final length"));
        }
        for (min, max, limit) in [
            (&c.lengths_min, &c.lengths_max, i64::from(i32::MAX)),
            (&c.delays_min, &c.delays_max, 60_000),
        ] {
            if min.is_empty() || min.len() > 4096 || min.len() != max.len() {
                return Err(InvalidMask("missing or inconsistent fragment ranges"));
            }
            for (&lo, &hi) in min.iter().zip(max) {
                range(lo, hi, limit)?;
            }
        }
        Ok(Self(c))
    }

    pub(super) fn wrap(self: &Arc<Self>, stream: BoxStream) -> io::Result<BoxStream> {
        self.wrap_with_limit(stream, None)
    }

    pub(super) fn wrap_with_limit(
        self: &Arc<Self>,
        stream: BoxStream,
        max_records: Option<usize>,
    ) -> io::Result<BoxStream> {
        let peer = stream.peer_addr()?;
        let local = stream.local_addr()?;
        let (reader, writer) = tokio::io::split(stream);
        Ok(Box::new(Fragment {
            plan: self.clone(),
            count: 0,
            max_records: max_records.map(|value| value.max(1) as u64),
            peer,
            local,
            reader: Some(reader),
            writer: Writer::Idle(writer),
        }))
    }

    fn hello(&self) -> bool {
        self.0.packets_from == 0 && self.0.packets_to == 1
    }

    fn selected(&self, count: u64, p: &[u8]) -> bool {
        if self.hello() {
            return count == 1 && p.len() > 5 && p[0] == 22 && record_len(p) <= p.len();
        }
        self.0.packets_from == 0
            || (self.0.packets_from as u64..=self.0.packets_to as u64).contains(&count)
    }

    async fn write(
        &self,
        w: &mut (impl AsyncWrite + Unpin),
        p: &[u8],
        max_records: Option<u64>,
    ) -> io::Result<()> {
        let c = &self.0;
        let max = between(c.max_split_min, c.max_split_max);
        let max = match max_records {
            Some(limit) if max == 0 || max > limit => limit,
            _ => max,
        };
        let hello = self.hello();
        let merge = hello && c.delays_max == [0];
        let (mut data, tail) = if hello {
            p[5..].split_at(record_len(p) - 5)
        } else {
            (p, &[][..])
        };
        let mut record = Vec::new();
        for split in 0.. {
            let i = split.min(c.lengths_min.len() - 1);
            let n = between(c.lengths_min[i], c.lengths_max[i]) as usize;
            let n = if max != 0 && split as u64 + 1 >= max {
                data.len()
            } else {
                n.min(data.len())
            };
            let (chunk, rest) = data.split_at(n);
            if hello {
                record.extend_from_slice(&p[..3]);
                record.extend_from_slice(&(n as u16).to_be_bytes());
                record.extend_from_slice(chunk);
                if !merge || rest.is_empty() {
                    w.write_all(&record).await?;
                    record.clear();
                }
            } else {
                w.write_all(chunk).await?;
            }
            if !merge {
                let i = split.min(c.delays_min.len() - 1);
                delay(between(c.delays_min[i], c.delays_max[i])).await;
            }
            if rest.is_empty() {
                if hello {
                    tracing::debug!(
                        records = split + 1,
                        merged_write = merge,
                        "FinalMask fragmented initial TLS handshake record"
                    );
                }
                return w.write_all(tail).await;
            }
            data = rest;
        }
        Ok(())
    }
}

fn record_len(p: &[u8]) -> usize {
    5 + u16::from_be_bytes([p[3], p[4]]) as usize
}

type Half = WriteHalf<BoxStream>;

// A selected Write can generate many delayed writes. Accept one bounded block
// and drive it independently of later polls (even if the caller now only
// reads). Never return Pending after consuming input. No per-fragment tasks.
enum Writer {
    Idle(Half),
    Busy(JoinHandle<io::Result<Half>>),
    Joined(BoxStream),
    Failed,
}

struct Fragment {
    plan: Arc<Plan>,
    count: u64,
    max_records: Option<u64>,
    peer: Option<StreamAddr>,
    local: Option<StreamAddr>,
    reader: Option<ReadHalf<BoxStream>>,
    writer: Writer,
}

impl Drop for Fragment {
    fn drop(&mut self) {
        if let Writer::Busy(task) = &self.writer {
            task.abort();
        }
    }
}

impl Fragment {
    fn ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&mut (dyn AsyncWrite + Unpin)>> {
        if let Writer::Busy(task) = &mut self.writer {
            let result = ready!(Pin::new(task).poll(cx));
            self.writer = Writer::Failed;
            let writer = result??;
            // Only a completed finite plan is transparent. In particular
            // packets_from == 0 also encodes the unbounded all-packets case.
            if self.plan.hello()
                || (self.plan.0.packets_from != 0 && self.count >= self.plan.0.packets_to as u64)
            {
                let reader = self.reader.take().ok_or(io::ErrorKind::BrokenPipe)?;
                self.writer = Writer::Joined(reader.unsplit(writer));
            } else {
                self.writer = Writer::Idle(writer);
            }
        }
        match &mut self.writer {
            Writer::Idle(w) => Poll::Ready(Ok(w)),
            Writer::Joined(w) => Poll::Ready(Ok(w)),
            _ => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
}

impl AsyncWrite for Fragment {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = this.count.saturating_add(1);
        let selected = this.plan.selected(count, buf);
        let writer = ready!(this.ready(cx))?;
        if !selected {
            let n = ready!(Pin::new(writer).poll_write(cx, buf))?;
            this.count = count;
            return Poll::Ready(Ok(n));
        }
        let Writer::Idle(mut writer) = std::mem::replace(&mut this.writer, Writer::Failed) else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        this.count = count;
        let plan = this.plan.clone();
        let max_records = this.max_records;
        let n = buf.len().min(128 * 1024);
        let data = buf[..n].to_vec();
        this.writer = Writer::Busy(tokio::spawn(async move {
            plan.write(&mut writer, &data, max_records).await?;
            Ok(writer)
        }));
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(ready!(self.ready(cx))?).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(ready!(self.ready(cx))?).poll_shutdown(cx)
    }
}

impl AsyncRead for Fragment {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Writer::Joined(stream) = &mut self.writer {
            return Pin::new(stream).poll_read(cx, buf);
        }
        Pin::new(self.reader.as_mut().ok_or(io::ErrorKind::BrokenPipe)?).poll_read(cx, buf)
    }
}

impl AsyncStream for Fragment {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn splice_socket(&self, direction: crate::SpliceDirection) -> Option<&tokio::net::TcpStream> {
        let Writer::Joined(io) = &self.writer else {
            return None;
        };
        io.splice_socket(direction)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn poll_splice(
        &mut self,
        cx: &mut Context<'_>,
        pipe: &crate::SplicePipe,
        direction: crate::SpliceDirection,
        limit: usize,
    ) -> Poll<io::Result<usize>> {
        match &mut self.writer {
            Writer::Joined(io) => io.poll_splice(cx, pipe, direction, limit),
            _ => Poll::Ready(Err(io::ErrorKind::Unsupported.into())),
        }
    }

    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self.peer.clone())
    }
    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self.local.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{Duration, Instant};

    #[derive(Default)]
    struct Sink(Vec<Vec<u8>>);
    impl AsyncWrite for Sink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.push(data.to_vec());
            Poll::Ready(Ok(data.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn config() -> Config {
        Config {
            lengths_min: vec![1, 2],
            lengths_max: vec![1, 2],
            delays_min: vec![0],
            delays_max: vec![0],
            max_split_min: 3,
            max_split_max: 3,
            ..Default::default()
        }
    }

    #[tokio::test(start_paused = true)]
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn only_completed_finite_plans_can_forward_splice() {
        use crate::SpliceDirection::{Read, Write};
        use tokio::{
            io::AsyncReadExt,
            net::{TcpListener, TcpStream},
        };
        for (packets_from, packets_to) in [(0, 0), (1, 2)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let socket = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let plan = Arc::new(
                Plan::new(Config {
                    packets_from,
                    packets_to,
                    ..config()
                })
                .unwrap(),
            );
            let mut stream = plan.wrap(Box::new(socket)).unwrap();
            for i in 1..=2 {
                stream.write_all(b"abcdefgh").await.unwrap();
                assert!(stream.splice_socket(Write).is_none());
                stream.flush().await.unwrap();
                for direction in [Read, Write] {
                    assert_eq!(
                        stream.splice_socket(direction).is_some(),
                        packets_to == 2 && i == 2
                    );
                }
            }
            stream.write_all(b"end").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut data = Vec::new();
            peer.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"abcdefghabcdefghend");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn packets_length_clamp_max_split_and_delay_after_last() {
        let plan = Plan::new(Config {
            packets_from: 2,
            packets_to: 3,
            delays_min: vec![1, 2],
            delays_max: vec![1, 2],
            ..config()
        })
        .unwrap();
        let data = b"abcdefghij";
        assert!(!plan.selected(1, data));
        assert!(plan.selected(2, data) && plan.selected(3, data));
        assert!(!plan.selected(4, data));
        let mut sink = Sink::default();
        let start = Instant::now();
        plan.write(&mut sink, data, None).await.unwrap();
        assert_eq!(sink.0, [b"a".to_vec(), b"bc".to_vec(), b"defghij".to_vec()]);
        assert!(start.elapsed() >= Duration::from_millis(5));
    }

    #[tokio::test]
    async fn record_limit_keeps_handshake_within_route12_default() {
        let plan = Plan::new(Config {
            packets_from: 0,
            packets_to: 1,
            lengths_min: vec![10],
            lengths_max: vec![30],
            delays_min: vec![0],
            delays_max: vec![0],
            max_split_min: 128,
            max_split_max: 128,
        })
        .unwrap();
        let payload = vec![0x42; 1000];
        let mut input = vec![0x16, 0x03, 0x01, 0, 0];
        input[3..5].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        input.extend_from_slice(&payload);
        let mut sink = Sink::default();
        plan.write(&mut sink, &input, Some(16)).await.unwrap();
        let out = sink.0.concat();
        let mut offset = 0;
        let mut records = 0;
        while offset < out.len() {
            let len = u16::from_be_bytes([out[offset + 3], out[offset + 4]]) as usize;
            offset += 5 + len;
            records += 1;
        }
        assert_eq!(records, 16);
        assert_eq!(offset, out.len());
    }

    #[tokio::test(start_paused = true)]
    async fn hello_rewrites_first_complete_record_only_and_preserves_tail() {
        let input = b"\x16\x03\x01\0\x06abcdef\x14\x03\x03\0\x01\x01";
        for d in [vec![0], vec![0, 0], vec![1]] {
            let plan = Plan::new(Config {
                packets_to: 1,
                delays_max: d.clone(),
                delays_min: d.clone(),
                ..config()
            })
            .unwrap();
            for n in 0..11 {
                assert!(!plan.selected(1, &input[..n]));
            }
            assert!(plan.selected(1, input));
            assert!(!plan.selected(2, input));
            let mut sink = Sink::default();
            plan.write(&mut sink, input, None).await.unwrap();
            assert_eq!(sink.0.len(), if d == [0] { 2 } else { 4 });
            assert_eq!(sink.0.concat(), b"\x16\x03\x01\0\x01a\x16\x03\x01\0\x02bc\x16\x03\x01\0\x03def\x14\x03\x03\0\x01\x01");
        }
    }
}
