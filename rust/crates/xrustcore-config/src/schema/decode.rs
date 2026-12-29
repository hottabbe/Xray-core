//! Adapt serde_json's value deserializer to encoding/json at struct boundaries.
//! Field names are case insensitive, null leaves a zero value, and a struct
//! cannot be populated by position from a JSON array. Maps and RawMessages
//! must keep their keys and values exactly as supplied.
use serde::{
    Deserialize, Deserializer,
    de::{
        Error, IntoDeserializer, Visitor,
        value::{MapDeserializer, SeqDeserializer},
    },
};
use serde_json::Value;

use super::{Result, invalid};

pub(super) fn decode<T: for<'de> Deserialize<'de>>(raw: &Value) -> Result<T> {
    T::deserialize(Input(raw)).map_err(invalid)
}

struct Input<'a>(&'a Value);

impl<'de> IntoDeserializer<'de, serde_json::Error> for Input<'de> {
    type Deserializer = Self;
    fn into_deserializer(self) -> Self {
        self
    }
}

impl<'de> Deserializer<'de> for Input<'de> {
    type Error = serde_json::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> serde_json::Result<V::Value> {
        self.0.deserialize_any(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> serde_json::Result<V::Value> {
        if self.0.is_null() {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> serde_json::Result<V::Value> {
        let array = self
            .0
            .as_array()
            .ok_or_else(|| Self::Error::custom("expected an array"))?;
        visitor.visit_seq(SeqDeserializer::new(array.iter().map(Input)))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> serde_json::Result<V::Value> {
        let object = self
            .0
            .as_object()
            .ok_or_else(|| Self::Error::custom(format!("expected {name} object")))?;
        let entries = object
            .iter()
            .filter(|(_, v)| !v.is_null())
            .filter_map(|(key, value)| {
                let field = fields.iter().find(|f| f.eq_ignore_ascii_case(key))?;
                Some((*field, Input(value)))
            });
        visitor.visit_map(MapDeserializer::new(entries))
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> serde_json::Result<V::Value> {
        self.0.deserialize_newtype_struct(name, visitor)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes
        byte_buf unit unit_struct tuple tuple_struct map enum identifier ignored_any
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
