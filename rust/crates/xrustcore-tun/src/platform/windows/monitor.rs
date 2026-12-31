use super::check;
use std::{
    collections::BTreeMap,
    ffi::c_void,
    io,
    ptr::null_mut,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
};
use windows_sys::Win32::{
    Foundation::HANDLE, NetworkManagement::IpHelper::*, Networking::WinSock::AF_UNSPEC,
};

// Pass a token, never a Rust allocation, to IP Helper. Even a late callback
// after failed cancellation cannot access a freed context. Coalesce bursts
// and run IP Helper queries on a separate thread, outside the callbacks.
static NEXT: AtomicUsize = AtomicUsize::new(1);
static SUBSCRIBERS: Mutex<BTreeMap<usize, mpsc::SyncSender<()>>> = Mutex::new(BTreeMap::new());

fn notify(context: *const c_void) {
    if let Ok(map) = SUBSCRIBERS.lock()
        && let Some(sender) = map.get(&(context as usize))
    {
        let _ = sender.try_send(());
    }
}

extern "system" fn route(
    context: *const c_void,
    _: *const MIB_IPFORWARD_ROW2,
    _: MIB_NOTIFICATION_TYPE,
) {
    notify(context);
}
extern "system" fn interface(
    context: *const c_void,
    _: *const MIB_IPINTERFACE_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    notify(context);
}

struct Watch {
    id: usize,
    handles: Vec<usize>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Drop for Watch {
    fn drop(&mut self) {
        SUBSCRIBERS.lock().unwrap().remove(&self.id);
        for handle in self.handles.drain(..) {
            // SAFETY: successful registrations are uniquely owned; cancellation
            // runs outside the callback and without holding the registry lock.
            if let Err(e) = check(unsafe { CancelMibChangeNotify2(handle as HANDLE) }) {
                tracing::warn!("TUN: cancelling IP Helper notification: {e}");
            }
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub(super) fn watch(
    refresh: Box<dyn Fn(io::Result<()>) + Send>,
) -> io::Result<Option<Box<dyn Send + Sync>>> {
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = mpsc::sync_channel(1);
    let mut watch = Watch {
        id,
        handles: Vec::new(),
        worker: None,
    };
    SUBSCRIBERS.lock().unwrap().insert(id, tx);
    let mut handle = null_mut();
    let context = id as *const c_void;
    // SAFETY: callbacks have static lifetime and treat the token as opaque.
    // Each handle is recorded immediately for partial startup rollback.
    unsafe {
        check(NotifyRouteChange2(
            AF_UNSPEC,
            Some(route),
            context,
            false,
            &mut handle,
        ))?;
        watch.handles.push(handle as usize);
        check(NotifyIpInterfaceChange(
            AF_UNSPEC,
            Some(interface),
            context,
            false,
            &mut handle,
        ))?;
        watch.handles.push(handle as usize);
    }
    notify(context); // close the gap between initial selection and registration
    watch.worker = Some(
        thread::Builder::new()
            .name("tun-routes".into())
            .spawn(move || {
                while rx.recv().is_ok() {
                    refresh(Ok(()));
                }
            })?,
    );
    Ok(Some(Box::new(watch)))
}
