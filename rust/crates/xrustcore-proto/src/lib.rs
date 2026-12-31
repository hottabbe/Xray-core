//! Xray and Hray protobuf messages, generated from the Go reference schemas.
//!
//! Rust modules follow protobuf packages, e.g. [`xray::core::Config`].
//! See [`typed_message`] for packing and resolving Xray settings by full name.

use std::sync::LazyLock;

pub use prost::{Message, Name};
pub use prost_reflect;
use prost_reflect::DescriptorPool;

// prost preserves the Go comments and nests Policy's types inside the policy package.
#[allow(clippy::doc_lazy_continuation, clippy::module_inception)]
mod generated {
    include!(concat!(env!("OUT_DIR"), "/xray.rs"));
}
pub use generated::xray;

mod diagnostic;
pub mod typed_message;
pub use typed_message::TypedMessageError;
pub use xray::common::serial::TypedMessage;

/// Full protobuf name of the root configuration, without a type URL prefix.
pub const CONFIG_FULL_NAME: &str = "xray.core.Config";

/// Serialized `google.protobuf.FileDescriptorSet`, including the gRPC services.
pub const FILE_DESCRIPTOR_SET: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/xray.bin"));

/// Shared, read-only registry built once from the embedded schemas.
pub fn descriptor_pool() -> &'static DescriptorPool {
    static POOL: LazyLock<DescriptorPool> = LazyLock::new(|| {
        DescriptorPool::decode(FILE_DESCRIPTOR_SET).expect("invalid build-time Xray descriptors")
    });
    &POOL
}
