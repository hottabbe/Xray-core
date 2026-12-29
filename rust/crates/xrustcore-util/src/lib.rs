//! Shared Xray identifiers, encodings, OS randomness and environment settings.

pub mod base64;
pub mod platform;
mod random;
mod uuid;

pub use platform::PlatformEnv;
pub use random::{fill_random, random_bytes};
pub use uuid::{ParseUuidError, Uuid};
