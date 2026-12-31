//! go-yaml v2 scalar and mapping conventions atop serde_yaml_ng's parser.
//! Keep the parser's alias, recursion and document limits.

use serde::de::{DeserializeSeed, Deserializer, EnumAccess, Error, MapAccess, SeqAccess, Visitor};
use serde_yaml_ng::{Mapping, Value};

#[derive(Clone, Copy)]
pub(super) struct Decoder<'a>(pub(super) &'a [u8]);

pub(super) enum Node {
    Merge,
    Data(Value),
}

impl Node {
    pub(super) fn value(self) -> Value {
        match self {
            Self::Merge => Value::from("<<"),
            Self::Data(value) => value,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Decoder<'de> {
    type Value = Node;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Decoder<'de> {
    type Value = Node;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a YAML value")
    }

    fn visit_unit<E>(self) -> Result<Node, E> {
        Ok(Node::Data(Value::Null))
    }

    fn visit_none<E>(self) -> Result<Node, E> {
        Ok(Node::Data(Value::Null))
    }

    fn visit_bool<E>(self, value: bool) -> Result<Node, E> {
        Ok(Node::Data(value.into()))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Node, E> {
        Ok(Node::Data(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Node, E> {
        Ok(Node::Data(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Node, E> {
        Ok(Node::Data(value.into()))
    }

    fn visit_str<E>(self, text: &str) -> Result<Node, E> {
        Ok(Node::Data(text.into()))
    }

    fn visit_borrowed_str<E: Error>(self, text: &'de str) -> Result<Node, E> {
        // Only contiguous source scalars are borrowed. serde_yaml_ng strips
        // quote delimiters from the borrowed slice; escaped and block scalars
        // go through visit_str and must never be reinterpreted.
        let Some(range) = self.0.subslice_range(text.as_bytes()) else {
            return self.visit_str(text);
        };
        let before = &self.0[..range.start];
        if matches!(before.last(), Some(b'\'' | b'"'))
            || before.trim_ascii_end().ends_with(b"!!str")
        {
            return self.visit_str(text);
        }
        match text {
            "<<" => Ok(Node::Merge),
            "yes" | "Yes" | "YES" | "y" | "Y" | "on" | "On" | "ON" => self.visit_bool(true),
            "no" | "No" | "NO" | "n" | "N" | "off" | "Off" | "OFF" => self.visit_bool(false),
            _ => {
                let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
                if digits.len() > 1
                    && digits.starts_with('0')
                    && digits.bytes().all(|b| b.is_ascii_digit())
                {
                    // A leading zero means octal; go-yaml falls back to
                    // decimal for digits such as 8 and 9.
                    if let Ok(value) = i64::from_str_radix(text, 8).or_else(|_| text.parse()) {
                        return self.visit_i64(value);
                    }
                }
                self.visit_str(text)
            }
        }
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Node, A::Error> {
        let mut values = Vec::new();
        while let Some(item) = seq.next_element_seed(self)? {
            values.push(item.value());
        }
        Ok(Node::Data(Value::Sequence(values)))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Node, A::Error> {
        let mut values = Mapping::new();
        while let Some(key) = map.next_key_seed(self)? {
            let value = map.next_value_seed(self)?.value();
            match key {
                Node::Data(key) => {
                    values.insert(key, value);
                }
                Node::Merge => {
                    let sources = match value {
                        Value::Sequence(items) => items,
                        value => vec![value],
                    };
                    for source in sources.into_iter().rev() {
                        let Value::Mapping(source) = source else {
                            return Err(A::Error::custom(
                                "map merge requires map or sequence of maps as the value",
                            ));
                        };
                        values.extend(source);
                    }
                }
            }
        }
        Ok(Node::Data(Value::Mapping(values)))
    }

    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<Node, A::Error> {
        let (tag, _) = data.variant::<String>()?;
        Err(A::Error::custom(format!("unsupported YAML tag !{tag}")))
    }
}
