//! Adapt serde_json's value deserializer to encoding/json at struct boundaries.
//! Field names are case insensitive, null leaves a zero value, and a struct
//! cannot be populated by position from a JSON array. Maps and RawMessages
//! must keep their keys and values exactly as supplied.
use std::{collections::HashMap, fmt};

use serde::{
    Deserialize, Deserializer,
    de::{
        Error, IntoDeserializer, Visitor,
        value::{MapDeserializer, SeqDeserializer},
    },
};
use serde_json::{Value, value::RawValue};

use super::{Result as ConfigResult, invalid};

pub(super) fn decode<T: for<'de> Deserialize<'de>>(raw: &Value) -> ConfigResult<T> {
    decode_text(raw).map_err(invalid)
}

pub(super) fn decode_text<T: for<'de> Deserialize<'de>>(raw: &Value) -> Result<T, DecodeError> {
    T::deserialize(Input(raw, None))
}

#[derive(Clone, Copy, Debug)]
enum Segment<K> {
    Field { key: K, name: K },
    Index(usize),
}

#[derive(Debug)]
pub(super) struct DecodeError {
    message: String,
    go_type: Option<(&'static str, String)>,
    relative_offset: Option<usize>,
    // Recorded from the failing value back toward the root.
    path: Vec<Segment<String>>,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DecodeError {}

impl Error for DecodeError {
    fn custom<T: fmt::Display>(message: T) -> Self {
        Self {
            message: message.to_string(),
            go_type: None,
            relative_offset: None,
            path: Vec::new(),
        }
    }
}

impl DecodeError {
    pub(super) fn go_diagnostic(&self, json: &[u8]) -> (Option<usize>, String) {
        if let Some(offset) = self.relative_offset {
            return (Some(offset), self.message.clone());
        }
        let Some((ty, ref found)) = self.go_type else {
            return (None, self.message.clone());
        };
        let mut field = String::from("Config");
        for segment in self.path.iter().rev() {
            use fmt::Write;
            match segment {
                Segment::Field { name, .. } => write!(&mut field, ".{name}").unwrap(),
                Segment::Index(index) => write!(&mut field, ".{index}").unwrap(),
            }
        }
        (
            self.value_offset(json),
            format!("json: cannot unmarshal {found} into Go struct field {field} of type {ty}"),
        )
    }

    fn value_offset(&self, json: &[u8]) -> Option<usize> {
        let mut raw = serde_json::from_slice::<&RawValue>(json).ok()?;
        for segment in self.path.iter().rev() {
            raw = match segment {
                Segment::Field { key, .. } => {
                    *serde_json::from_str::<HashMap<String, &RawValue>>(raw.get())
                        .ok()?
                        .get(key)?
                }
                Segment::Index(index) => *serde_json::from_str::<Vec<&RawValue>>(raw.get())
                    .ok()?
                    .get(*index)?,
            };
        }
        let value = raw.get();
        let start = value.as_ptr() as usize - json.as_ptr() as usize;
        Some(
            start
                + if value.starts_with(['[', '{']) {
                    1
                } else {
                    value.len()
                },
        )
    }
}

fn go_type_name(value: &Value) -> &'static str {
    match value {
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
        Value::Null => "null",
    }
}

#[derive(Clone, Copy)]
struct Input<'a>(&'a Value, Option<Segment<&'a str>>);

impl Input<'_> {
    fn positioned<T>(self, result: Result<T, DecodeError>) -> Result<T, DecodeError> {
        result.map_err(|mut error| {
            if let Some(segment) = self.1 {
                error.path.push(match segment {
                    Segment::Field { key, name } => Segment::Field {
                        key: key.into(),
                        name: name.into(),
                    },
                    Segment::Index(index) => Segment::Index(index),
                });
            }
            error
        })
    }
}

impl<'de> IntoDeserializer<'de, DecodeError> for Input<'de> {
    type Deserializer = Self;
    fn into_deserializer(self) -> Self {
        self
    }
}

struct MapKey<'a>(&'a str);

impl<'de> IntoDeserializer<'de, DecodeError> for MapKey<'de> {
    type Deserializer = Self;
    fn into_deserializer(self) -> Self {
        self
    }
}

impl<'de> Deserializer<'de> for MapKey<'de> {
    type Error = DecodeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DecodeError> {
        visitor.visit_borrowed_str(self.0)
    }

    // Policy levels are keyed by unsigned user levels even though JSON object
    // keys are strings. Preserve the integer-key support of serde_json.
    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DecodeError> {
        visitor.visit_u32(self.0.parse().map_err(DecodeError::custom)?)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u64 u128 f32 f64 char str string bytes
        byte_buf option unit unit_struct newtype_struct seq tuple tuple_struct map struct
        enum identifier ignored_any
    }
}

macro_rules! scalar {
    ($($method:ident => $ty:literal),+ $(,)?) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DecodeError> {
            self.positioned(self.0.$method(visitor).map_err(|error| {
                let mut error = DecodeError::custom(error);
                let found = match self.0 {
                    Value::Number(n) if $ty != "bool" && $ty != "string" => format!("number {n}"),
                    value => go_type_name(value).into(),
                };
                error.go_type = Some(($ty, found));
                error
            }))
        }
    )+};
}

impl<'de> Deserializer<'de> for Input<'de> {
    type Error = DecodeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DecodeError> {
        match self.0 {
            Value::Object(_) => self.deserialize_map(visitor),
            Value::Array(_) => self.deserialize_seq(visitor),
            value => self.positioned(value.deserialize_any(visitor).map_err(DecodeError::custom)),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DecodeError> {
        if self.0.is_null() {
            self.positioned(visitor.visit_none())
        } else {
            self.positioned(visitor.visit_some(Input(self.0, None)))
        }
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DecodeError> {
        self.positioned(self.0.as_array().map_or_else(
            || Err(DecodeError::custom("expected an array")),
            |array| {
                let entries = array
                    .iter()
                    .enumerate()
                    .map(|(index, value)| Input(value, Some(Segment::Index(index))));
                visitor.visit_seq(SeqDeserializer::new(entries))
            },
        ))
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DecodeError> {
        self.positioned(self.0.as_object().map_or_else(
            || Err(DecodeError::custom("expected a map")),
            |object| {
                let entries = object.iter().map(|(key, value)| {
                    let key = key.as_str();
                    (
                        MapKey(key),
                        Input(value, Some(Segment::Field { key, name: key })),
                    )
                });
                visitor.visit_map(MapDeserializer::new(entries))
            },
        ))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, DecodeError> {
        self.positioned(self.0.as_object().map_or_else(
            || Err(DecodeError::custom(format!("expected {name} object"))),
            |object| {
                let entries =
                    object
                        .iter()
                        .filter(|(_, v)| !v.is_null())
                        .filter_map(|(key, value)| {
                            let name = *fields.iter().find(|f| f.eq_ignore_ascii_case(key))?;
                            Some((name, Input(value, Some(Segment::Field { key, name }))))
                        });
                visitor.visit_map(MapDeserializer::new(entries))
            },
        ))
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, DecodeError> {
        if name == "PortList" && !matches!(self.0, Value::Number(_) | Value::String(_)) {
            let raw = self.0.to_string();
            let mut error = DecodeError::custom(format!(
                "infra/conf: invalid port: {raw} > json: cannot unmarshal {} into Go value of type uint32",
                go_type_name(self.0)
            ));
            // Go's PortList.UnmarshalJSON decodes the field again into uint32;
            // its error offset is relative to that field.
            error.relative_offset = Some(if self.0.is_boolean() { raw.len() } else { 1 });
            return self.positioned(Err(error));
        }
        self.positioned(visitor.visit_newtype_struct(Input(self.0, None)))
    }

    scalar! {
        deserialize_bool => "bool", deserialize_str => "string", deserialize_string => "string",
        deserialize_u8 => "uint8", deserialize_u16 => "uint16", deserialize_u32 => "uint32",
        deserialize_u64 => "uint64", deserialize_i8 => "int8", deserialize_i16 => "int16",
        deserialize_i32 => "int32", deserialize_i64 => "int64",
        deserialize_f32 => "float32", deserialize_f64 => "float64",
    }

    serde::forward_to_deserialize_any! {
        i128 u128 char bytes byte_buf unit unit_struct tuple tuple_struct enum identifier ignored_any
    }
}

#[cfg(test)]
mod tests {
    use super::super::{ConfigValue, build_config, dump_config};
    use serde_json::json;

    #[test]
    fn struct_keys_fold_but_raw_settings_and_map_keys_do_not() {
        let input = ConfigValue::Json(json!({
            "LOG":{"Access":null, "LogLEVEL":"info"},
            "OutBounds":[{"Protocol":"freedom","settings":{"Example":null,"empty":""}}],
            "Env":{"KeY":""}
        }));
        assert_eq!(
            dump_config(&input).unwrap(),
            json!({
                "log":{"dnsLog":false, "logLevel":"info"},
                "outbounds":[{"protocol":"freedom","settings":{"Example":null,"empty":""}}],
                "env":{"KeY":""}
            })
        );
        assert_eq!(build_config(&input).unwrap().outbound.len(), 1);
    }

    #[test]
    fn arrays_are_not_positional_configuration_objects() {
        for value in [
            json!([]),
            json!({"log":[]}),
            json!({"inbounds":[[]]}),
            json!({"outbounds":[{"protocol":"freedom","streamSettings":[]}]}),
        ] {
            let input = ConfigValue::Json(value);
            assert!(dump_config(&input).is_err());
            assert!(build_config(&input).is_err());
        }
    }
}
