use std::{
    io,
    os::fd::OwnedFd,
    task::{Context, Poll, ready},
};

use rustix::pipe::{PipeFlags, SpliceFlags, pipe_with, splice};
use tokio::{io::Interest, net::TcpStream};

const SPLICE_PIPE_SIZE: usize = 1 << 20;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SpliceDirection {
    Read,
    Write,
}

/// Nonblocking kernel pipe shared by the read and write sides of one copy
/// direction. Only one socket is waited on at a time.
pub struct SplicePipe {
    reader: OwnedFd,
    writer: OwnedFd,
}

impl SplicePipe {
    pub fn new() -> io::Result<Self> {
        let (reader, writer) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK)?;
        // Match Go's splice pipe sizing so one drain/pump pair can move up
        // to 1 MiB. A smaller kernel limit (or permission failure) is fine.
        let _ = rustix::pipe::fcntl_setpipe_size(&reader, SPLICE_PIPE_SIZE);
        Ok(Self { reader, writer })
    }

    /// Recover bytes already removed from a source when the destination does
    /// not support splice. The caller has tracked the amount in the pipe.
    pub fn drain(&self, mut dst: &mut [u8]) -> io::Result<()> {
        while !dst.is_empty() {
            match rustix::io::read(&self.reader, &mut *dst) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => dst = &mut dst[n..],
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    pub fn poll_transfer(
        &self,
        cx: &mut Context<'_>,
        socket: &TcpStream,
        direction: SpliceDirection,
        limit: usize,
    ) -> Poll<io::Result<usize>> {
        let flags = SpliceFlags::NONBLOCK | SpliceFlags::MOVE;
        loop {
            let interest = match direction {
                SpliceDirection::Read => {
                    ready!(socket.poll_read_ready(cx))?;
                    Interest::READABLE
                }
                SpliceDirection::Write => {
                    ready!(socket.poll_write_ready(cx))?;
                    Interest::WRITABLE
                }
            };
            let result = socket.try_io(interest, || {
                match direction {
                    SpliceDirection::Read => splice(socket, None, &self.writer, None, limit, flags),
                    SpliceDirection::Write => {
                        splice(&self.reader, None, socket, None, limit, flags)
                    }
                }
                .map_err(io::Error::from)
            });
            match result {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) => {}
                result => return Poll::Ready(result),
            }
        }
    }
}
