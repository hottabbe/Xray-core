//! FFI and JNI bindings for the safe [`xrustcore_libxray`] crate.
//!
//! `unsafe` is denied at the crate level. Only [`ffi`] (C ABI + raw fd
//! ownership transfer) and [`jni_bridge`] (JNI native entry points and Java
//! callbacks) opt out with a module-local `allow(unsafe_code)`.
//!
//! The Java API keeps the gomobile-compatible `libXray.LibXray`,
//! `libXray.DialerController` and `libXray.ProcessFinder` signatures so Hray
//! Android can replace its Go libXray AAR without source changes.

#![deny(unsafe_code)]

mod ffi;
mod jni_bridge;
