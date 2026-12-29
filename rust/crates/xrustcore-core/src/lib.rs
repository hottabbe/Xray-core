//! XRustCore library entry point for embedders and the CLI.
//!

mod instance;
mod registry;

pub use async_trait::async_trait;
pub use instance::{
    Component, ComponentError, ComponentResult, CoreError, Instance, InstanceState, ShutdownErrors,
};
pub use registry::{DuplicateName, FactoryRegistry};
pub use xrustcore_session::CancellationToken;

/// Version of the Rust core, independent of the Go reference release.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Target Xray reference release for compatibility tests.
pub const COMPAT_XRAY_VERSION: &str = "26.12.22";

/// Identifies this build and its Xray compatibility target.
pub fn version_statement() -> String {
    format!("XRustCore {VERSION} (Xray {COMPAT_XRAY_VERSION} compatibility target)")
}

#[cfg(test)]
mod tests {
    use super::{VERSION, version_statement};

    #[test]
    fn version_has_three_numeric_components() {
        let parts: Vec<_> = VERSION.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert!(parts.iter().all(|part| part.parse::<u64>().is_ok()));
    }

    #[test]
    fn statement_names_the_reference_without_changing_the_package_version() {
        assert_eq!(
            version_statement(),
            format!("XRustCore {VERSION} (Xray 26.12.22 compatibility target)")
        );
    }
}
