use super::{WindowsOptions, dll::Library, ip, wide};
use crate::{
    DeviceError, InterfaceRef, IpDevice, IpPrefix, NativeTunOptions,
    platform::windows_plan::adapter_guid,
};
use async_trait::async_trait;
use std::{
    io,
    path::Path,
    ptr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};
use tokio::sync::mpsc;
use windows_sys::{
    Win32::{Foundation::*, System::Threading::*},
    core::GUID,
};

// Keep each export's ABI next to its name (wintun.h). No DLL pointers
// escape Api, including on partial symbol resolution failure.
macro_rules! api {
    ($($field:ident: $name:literal => $ty:ty),+ $(,)?) => {
        struct Api { $($field: $ty,)+ _dll: Library }
        impl Api {
            fn load(path: Option<&Path>) -> io::Result<Self> {
                if path.is_some_and(|p| !p.is_absolute()) {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput,"Wintun DLL path must be absolute"));
                }
                let dll = Library::load(path.unwrap_or(Path::new("wintun.dll")),true)?;
                Ok(Self {
                    $(
                        // SAFETY: these are the system calling convention and
                        // prototypes from wintun.h; _dll owns the code.
                        $field: unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize,$ty>(dll.symbol($name)?) },
                    )+
                    _dll:dll,
                })
            }
        }
    };
}
api! {
    open: c"WintunOpenAdapter" => unsafe extern "system" fn(*const u16) -> HANDLE,
    create: c"WintunCreateAdapter" => unsafe extern "system" fn(*const u16,*const u16,*const GUID) -> HANDLE,
    close: c"WintunCloseAdapter" => unsafe extern "system" fn(HANDLE),
    luid: c"WintunGetAdapterLUID" => unsafe extern "system" fn(HANDLE,*mut u64),
    start: c"WintunStartSession" => unsafe extern "system" fn(HANDLE,u32) -> HANDLE,
    end: c"WintunEndSession" => unsafe extern "system" fn(HANDLE),
    event: c"WintunGetReadWaitEvent" => unsafe extern "system" fn(HANDLE) -> HANDLE,
    receive: c"WintunReceivePacket" => unsafe extern "system" fn(HANDLE,*mut u32) -> *mut u8,
    release: c"WintunReleaseReceivePacket" => unsafe extern "system" fn(HANDLE,*const u8),
    allocate: c"WintunAllocateSendPacket" => unsafe extern "system" fn(HANDLE,u32) -> *mut u8,
    send: c"WintunSendPacket" => unsafe extern "system" fn(HANDLE,*const u8),
}

// Wintun sessions support concurrent read/write. Only the last Arc ends
// the session, after the reader exits and every ring buffer is returned.
struct Session {
    api: Api,
    adapter: usize,
    handle: usize,
    stop: usize,
    closed: AtomicBool,
}

impl Session {
    fn open(options: &WindowsOptions) -> io::Result<(Self, u64)> {
        let guid = GUID::from_u128(adapter_guid(&options.name, &options.guid)?);
        let name = wide(&options.name)?;
        let desc = wide(if options.desc.is_empty() {
            "Wintun"
        } else {
            &options.desc
        })?;
        let api = Api::load(options.dll.as_deref())?;
        // SAFETY: both UTF-16 strings and the GUID live through the calls.
        let adapter = unsafe {
            let existing = (api.open)(name.as_ptr());
            if existing.is_null() {
                (api.create)(name.as_ptr(), desc.as_ptr(), &guid)
            } else {
                existing
            }
        };
        if adapter.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut session = Self {
            api,
            adapter: adapter as usize,
            handle: 0,
            stop: 0,
            closed: AtomicBool::new(false),
        };
        let mut luid = 0;
        // SAFETY: adapter is live; 8 MiB is a legal power-of-two capacity.
        unsafe {
            (session.api.luid)(adapter, &mut luid);
            session.handle = (session.api.start)(adapter, 0x800000) as usize;
        }
        if session.handle == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: unnamed manual-reset event with default security.
        session.stop = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) } as usize;
        if session.stop == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((session, luid))
    }

    fn read(&self, event: usize, packets: mpsc::Sender<Vec<u8>>) {
        let handle = self.handle as HANDLE;
        let events = [self.stop as HANDLE, event as HANDLE];
        while !self.closed.load(Ordering::Acquire) {
            let mut size = 0;
            // SAFETY: session is retained by the worker, size is writable.
            let packet = unsafe { (self.api.receive)(handle, &mut size) };
            if packet.is_null() {
                if io::Error::last_os_error().raw_os_error() != Some(ERROR_NO_MORE_ITEMS as i32) {
                    break;
                }
                // SAFETY: both events remain live until the worker is joined.
                if unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, INFINITE) }
                    != WAIT_OBJECT_0 + 1
                {
                    break;
                }
                continue;
            }
            // SAFETY: Wintun grants read access to size bytes until release;
            // return the ring slot before potentially blocking on the channel.
            let payload = unsafe {
                let copy = (1..=65535)
                    .contains(&size)
                    .then(|| std::slice::from_raw_parts(packet, size as usize).to_vec());
                (self.api.release)(handle, packet);
                copy
            };
            let Some(payload) = payload else { break };
            if packets.blocking_send(payload).is_err() {
                break;
            }
        }
    }

    fn write(&self, bytes: &[u8]) -> Result<(), DeviceError> {
        if self.closed.load(Ordering::Acquire) || !(1..=65535).contains(&bytes.len()) {
            return Err(DeviceError);
        }
        let handle = self.handle as HANDLE;
        // SAFETY: the live session grants a private writable slot of exactly
        // this length. Send consumes the slot. Neither ring operation waits.
        unsafe {
            let packet = (self.api.allocate)(handle, bytes.len() as u32);
            if packet.is_null() {
                return Err(DeviceError);
            }
            ptr::copy_nonoverlapping(bytes.as_ptr(), packet, bytes.len());
            (self.api.send)(handle, packet);
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: unique owner; also handles failed initialization. The
        // read-wait event belongs to Wintun and must not be closed here.
        unsafe {
            if self.stop != 0 {
                CloseHandle(self.stop as HANDLE);
            }
            if self.handle != 0 {
                (self.api.end)(self.handle as HANDLE);
            }
            (self.api.close)(self.adapter as HANDLE);
        }
    }
}

struct Running {
    reader: Option<thread::JoinHandle<()>>,
    _settings: ip::Settings,
    session: Arc<Session>,
}

impl Running {
    fn stop(&self) {
        self.session.closed.store(true, Ordering::Release);
        // SAFETY: the session owns this event for the entire call.
        unsafe {
            SetEvent(self.session.stop as HANDLE);
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        // Field order reverts settings before ending the session.
    }
}

pub struct NativeTun {
    // Drop the receiver first, so a reader blocked on backpressure exits.
    packets: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    running: Mutex<Option<Running>>,
    interface: InterfaceRef,
}

impl NativeTun {
    pub fn create(name: &str, mtu: usize, addresses: &[IpPrefix], _up: bool) -> io::Result<Self> {
        Self::create_windows(WindowsOptions {
            name: name.into(),
            mtu,
            addresses: addresses.to_vec(),
            ..Default::default()
        })
    }
    pub fn create_with_options(
        name: &str,
        mtu: usize,
        addresses: &[IpPrefix],
        up: bool,
        options: NativeTunOptions,
    ) -> io::Result<Vec<Self>> {
        if options.queues != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Wintun requires one queue",
            ));
        }
        Self::create(name, mtu, addresses, up).map(|tun| vec![tun])
    }

    /// Blocking startup, including IP Helper's adapter-readiness retries.
    pub fn create_windows(options: WindowsOptions) -> io::Result<Self> {
        WindowsAdapter::open(options)?.start()
    }

    pub fn vnet_hdr_len(&self) -> usize {
        0
    }
    pub fn offload_features(&self) -> u32 {
        0
    }
}

/// Open session before changing any routes, so the runtime can select
/// and bind the physical interface first, as in Go's NewTun/Start split.
pub struct WindowsAdapter {
    session: Arc<Session>,
    luid: u64,
    options: WindowsOptions,
}

impl WindowsAdapter {
    pub fn open(options: WindowsOptions) -> io::Result<Self> {
        if !(68..=65535).contains(&options.mtu) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (session, luid) = Session::open(&options)?;
        Ok(Self {
            session: Arc::new(session),
            luid,
            options,
        })
    }

    pub fn interface_ref(&self) -> io::Result<InterfaceRef> {
        ip::interface_ref(self.luid)
    }

    pub fn start(self) -> io::Result<NativeTun> {
        let Self {
            session,
            luid,
            options,
        } = self;
        // SAFETY: session is valid and owns the returned event.
        let event = unsafe { (session.api.event)(session.handle as HANDLE) } as usize;
        if event == 0 {
            return Err(io::Error::last_os_error());
        }
        let settings = ip::Settings::apply(luid, &options)?;
        let interface = ip::interface_ref(luid)?;
        let (tx, rx) = mpsc::channel(128);
        let worker = session.clone();
        let reader = thread::Builder::new()
            .name("wintun-read".into())
            .spawn(move || worker.read(event, tx))?;
        Ok(NativeTun {
            packets: tokio::sync::Mutex::new(rx),
            running: Mutex::new(Some(Running {
                reader: Some(reader),
                _settings: settings,
                session,
            })),
            interface,
        })
    }
}

#[async_trait]
impl IpDevice for NativeTun {
    fn interface_ref(&self) -> Option<InterfaceRef> {
        Some(self.interface.clone())
    }
    async fn read_packet(&self) -> Result<Vec<u8>, DeviceError> {
        let packet = self.packets.lock().await.recv().await.ok_or(DeviceError)?;
        if self.running.lock().unwrap().is_none() {
            return Err(DeviceError);
        }
        Ok(packet)
    }
    async fn write_packet(&self, packet: &[u8]) -> Result<(), DeviceError> {
        self.running
            .lock()
            .unwrap()
            .as_ref()
            .ok_or(DeviceError)?
            .session
            .write(packet)
    }
    async fn close(&self) {
        // Signal first so a pending recv releases the lock, then close the
        // channel before taking ownership (cancellation-safe even when full).
        if let Some(running) = self.running.lock().unwrap().as_ref() {
            running.stop();
        }
        self.packets.lock().await.close();
        let running = self.running.lock().unwrap().take();
        if let Some(running) = running {
            let _ = tokio::task::spawn_blocking(move || drop(running)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn missing_dll_is_a_startup_error() {
        let path = std::env::current_exe().unwrap().join("wintun.dll");
        let error = Api::load(Some(&path)).err().unwrap();
        assert!(error.to_string().contains("wintun.dll"));
    }

    #[tokio::test]
    #[ignore = "requires an elevated Windows process and wintun.dll"]
    async fn cancellation_bounds_and_shutdown() -> io::Result<()> {
        let name = format!("XRustTest-{}", xrustcore_util::Uuid::new_v4()?);
        let tun = Arc::new(NativeTun::create(&name, 1500, &[], true)?);
        assert!(tun.write_packet(&[]).await.is_err());
        assert!(tun.write_packet(&vec![0; 65536]).await.is_err());
        let reader = tun.clone();
        let handle = tokio::spawn(async move { while reader.read_packet().await.is_ok() {} });
        tokio::task::yield_now().await;
        tokio::time::timeout(Duration::from_secs(10), async {
            tun.close().await;
            handle.await.unwrap();
            tun.close().await;
            assert!(tun.read_packet().await.is_err());
            assert!(tun.write_packet(&[0x45; 20]).await.is_err());
        })
        .await
        .map_err(io::Error::other)
    }
}
