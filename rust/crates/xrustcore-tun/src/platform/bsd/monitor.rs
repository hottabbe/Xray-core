//! AF_ROUTE is a change notification source only. Re-read the table rather
//! than decoding OS/version-dependent rt_msghdr layouts.

use std::{
    io,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    thread,
};

use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, poll},
    sys::socket::{MsgFlags, recv},
};

pub(super) struct Monitor {
    stop: UnixStream,
    worker: Option<thread::JoinHandle<()>>,
}

impl Monitor {
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    pub(super) fn start(refresh: Box<dyn Fn(io::Result<()>) + Send>) -> io::Result<Self> {
        use nix::sys::socket::{AddressFamily, SockFlag, SockType, socket};
        #[cfg(target_os = "freebsd")]
        let flags = SockFlag::SOCK_CLOEXEC;
        #[cfg(target_os = "macos")]
        let flags = SockFlag::empty();
        let fd = socket(AddressFamily::Route, SockType::Raw, flags, None)?;
        #[cfg(target_os = "macos")]
        nix::fcntl::fcntl(
            &fd,
            nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
        )?;
        Self::spawn(fd, refresh)
    }

    fn spawn(fd: OwnedFd, refresh: Box<dyn Fn(io::Result<()>) + Send>) -> io::Result<Self> {
        let (stop, wake) = UnixStream::pair()?;
        let worker = thread::Builder::new()
            .name("tun-routes".into())
            .spawn(move || {
                // Close the discovery/subscription gap, then coalesce bursts.
                refresh(Ok(()));
                let mut buf = vec![0; 65536];
                loop {
                    match wait(&fd, &wake, &mut buf) {
                        Ok(true) => refresh(Ok(())),
                        Ok(false) => break,
                        Err(error) => {
                            refresh(Err(error));
                            break;
                        }
                    }
                }
            })?;
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }
}

fn wait(fd: &OwnedFd, wake: &UnixStream, buf: &mut [u8]) -> io::Result<bool> {
    let mut fds = [
        PollFd::new(wake.as_fd(), PollFlags::POLLIN),
        PollFd::new(fd.as_fd(), PollFlags::POLLIN),
    ];
    loop {
        // Periodic resync covers dropped notifications and transient errors.
        match poll(&mut fds, 30_000u16) {
            Err(Errno::EINTR) => continue,
            Err(error) => return Err(error.into()),
            Ok(0) => return Ok(true),
            Ok(_) => break,
        }
    }
    if fds[0].any() == Some(true) {
        return Ok(false);
    }
    // Bound the drain so a continuous stream cannot starve cancellation.
    for _ in 0..256 {
        match recv(fd.as_raw_fd(), buf, MsgFlags::MSG_DONTWAIT) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Err(Errno::EAGAIN | Errno::ENOBUFS) => break,
            Err(Errno::EINTR) | Ok(_) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(true)
}

impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = self.stop.shutdown(std::net::Shutdown::Both);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[test]
fn wakes_for_route_events_and_joins_while_idle() {
    use std::{os::unix::net::UnixDatagram, sync::mpsc, time::Duration};
    let (writer, reader) = UnixDatagram::pair().unwrap();
    let (tx, rx) = mpsc::channel();
    let monitor = Monitor::spawn(
        reader.into(),
        Box::new(move |result| tx.send(result).unwrap()),
    )
    .unwrap();
    rx.recv_timeout(Duration::from_secs(2)).unwrap().unwrap();
    writer.send(&[1]).unwrap();
    rx.recv_timeout(Duration::from_secs(2)).unwrap().unwrap();
    drop(monitor);
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::TryRecvError::Disconnected)
    ));
}
