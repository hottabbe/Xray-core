//! Xray's `common/serial` envelope uses a bare protobuf full name, not an `Any` URL.
//!
//! Use [`TypedMessage::pack`] and [`TypedMessage::unpack`] for known settings.
//! For a type chosen at runtime, populate a [`new_message`] with
//! [`DynamicMessage::try_set_field_by_name`], then use [`TypedMessage::pack_dynamic`].

use prost::{Message, Name};
use prost_reflect::{DynamicMessage, ReflectMessage};
use thiserror::Error;

use crate::{TypedMessage, descriptor_pool};

/// Failure to resolve a message type or decode its payload.
#[derive(Debug, Error)]
pub enum TypedMessageError {
    #[error("unknown Xray protobuf message type {0:?}")]
    UnknownType(String),
    #[error("expected protobuf message type {expected:?}, got {actual:?}")]
    TypeMismatch { expected: String, actual: String },
    #[error("invalid protobuf payload for {name}: {source}")]
    InvalidPayload {
        name: String,
        source: prost::DecodeError,
    },
}

/// Creates an empty instance by full name, like Go's `serial.GetInstance`.
pub fn new_message(full_name: &str) -> Result<DynamicMessage, TypedMessageError> {
    descriptor_pool()
        .get_message_by_name(full_name)
        // Go's type registry has neither leading-dot aliases nor synthetic map entries.
        .filter(|desc| desc.full_name() == full_name && !desc.is_map_entry())
        .map(DynamicMessage::new)
        .ok_or_else(|| TypedMessageError::UnknownType(full_name.to_owned()))
}

impl TypedMessage {
    /// Packs a generated message without initializing the reflection registry.
    pub fn pack<M: Name>(message: &M) -> Self {
        Self {
            r#type: M::full_name(),
            value: message.encode_to_vec(),
        }
    }

    /// Packs a dynamic message using its descriptor's full name.
    pub fn pack_dynamic(message: &DynamicMessage) -> Self {
        Self {
            r#type: message.descriptor().full_name().to_owned(),
            value: message.encode_to_vec(),
        }
    }

    /// Checks the type before decoding, even for wire-compatible message types.
    pub fn unpack<M: Name + Default>(&self) -> Result<M, TypedMessageError> {
        let expected = M::full_name();
        if self.r#type != expected {
            return Err(TypedMessageError::TypeMismatch {
                expected,
                actual: self.r#type.clone(),
            });
        }
        self.decode_into(M::default())
    }

    /// Resolves `type` and decodes `value` like Go's `(*TypedMessage).GetInstance`.
    pub fn unpack_dynamic(&self) -> Result<DynamicMessage, TypedMessageError> {
        self.decode_into(new_message(&self.r#type)?)
    }

    fn decode_into<M: Message>(&self, mut message: M) -> Result<M, TypedMessageError> {
        message.merge(self.value.as_slice()).map_err(|source| {
            TypedMessageError::InvalidPayload {
                name: self.r#type.clone(),
                source,
            }
        })?;
        Ok(message)
    }
}
