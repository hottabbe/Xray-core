use std::{ffi::CStr, io, os::windows::ffi::OsStrExt, path::Path, ptr::null_mut};
use windows_sys::Win32::{
    Foundation::{FreeLibrary, HMODULE},
    System::LibraryLoader::*,
};

pub(super) struct Library(usize);

impl Library {
    pub(super) fn load(path: &Path, application: bool) -> io::Result<Self> {
        let mut flags = LOAD_LIBRARY_SEARCH_SYSTEM32;
        if application {
            flags |= LOAD_LIBRARY_SEARCH_APPLICATION_DIR;
        }
        let mut name: Vec<_> = path.as_os_str().encode_wide().collect();
        if name.contains(&0) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        name.push(0);
        // SAFETY: NUL terminated path, restricted search directories; the
        // returned module stays loaded until the last use of its exports.
        let module = unsafe { LoadLibraryExW(name.as_ptr(), null_mut(), flags) };
        if module.is_null() {
            return Err(io::Error::other(format!(
                "loading {}: {}",
                path.display(),
                io::Error::last_os_error()
            )));
        }
        Ok(Self(module as usize))
    }

    pub(super) fn symbol(&self, name: &CStr) -> io::Result<unsafe extern "system" fn() -> isize> {
        // SAFETY: self owns the module and name includes the trailing NUL.
        unsafe { GetProcAddress(self.0 as HMODULE, name.as_ptr().cast()) }.ok_or_else(|| {
            io::Error::other(format!(
                "missing DLL export {name:?}: {}",
                io::Error::last_os_error()
            ))
        })
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: paired with the single successful LoadLibraryExW.
        unsafe {
            FreeLibrary(self.0 as HMODULE);
        }
    }
}
