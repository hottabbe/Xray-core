use std::{collections::HashMap, fmt};

use xrustcore_util::is_sensitive_header;

use crate::xray;

include!("redacted_messages.rs");

struct HeaderMap<'a>(&'a HashMap<String, String>);

impl fmt::Debug for HeaderMap<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.0.iter().map(|(key, value)| (key, header(value, key))))
            .finish()
    }
}

fn header<'a>(value: &'a impl fmt::Debug, key: &str) -> &'a dyn fmt::Debug {
    if is_sensitive_header(key) {
        &"<redacted>"
    } else {
        value
    }
}

macro_rules! field_view {
    ($this:ident, headers, $field:ident) => {
        HeaderMap(&$this.$field)
    };
    ($this:ident, header, $field:ident, $key:ident) => {
        header(&$this.$field, &$this.$key)
    };
}

macro_rules! implement_debug {
    ($($name:literal => $path:path {
        [$($visible:ident),*], [$($secret:ident),*]
        $(, $view:ident($field:ident $(, $arg:ident)*))?
    })*) => {
        $(
            impl fmt::Debug for $path {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.debug_struct(<Self as prost::Name>::NAME)
                        $(.field(stringify!($visible).trim_start_matches("r#"), &self.$visible))*
                        $(.field(stringify!($secret), &"<redacted>"))*
                        $(.field(stringify!($field), &field_view!(self, $view, $field $(, $arg)*)))?
                        .finish()
                }
            }
        )*
    };
}

redacted_messages!(implement_debug);

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "test-secret-value";

    trait Sample {
        fn sample() -> Self;
    }

    impl Sample for String {
        fn sample() -> Self {
            SAMPLE.into()
        }
    }

    impl Sample for u8 {
        fn sample() -> Self {
            173
        }
    }

    impl<T: Sample> Sample for Vec<T> {
        fn sample() -> Self {
            vec![T::sample()]
        }
    }

    impl Sample for HashMap<String, String> {
        fn sample() -> Self {
            HashMap::from([("Proxy-Authorization".into(), SAMPLE.into())])
        }
    }

    fn mark<T: Sample>(target: &mut T) {
        *target = T::sample();
    }

    macro_rules! seed_view {
        ($message:ident, headers, $field:ident) => {
            mark(&mut $message.$field);
            $message.$field.insert("Accept".into(), "visible".into());
            assert!(format!("{:?}", $message).contains("visible"));
        };
        ($message:ident, header, $field:ident, $key:ident) => {
            mark(&mut $message.$field);
            $message.$key = "aUtHoRiZaTiOn".into();
        };
    }

    macro_rules! test_messages {
        ($($name:literal => $path:path {
            [$($visible:ident),*], [$($secret:ident),*]
            $(, $view:ident($field:ident $(, $arg:ident)*))?
        })*) => {
            #[test]
            fn generated_credentials_are_redacted() {
                $({
                    let mut message = <$path>::default();
                    $(mark(&mut message.$secret);)*
                    $(seed_view!(message, $view, $field $(, $arg)*);)?
                    let output = format!("{message:#?}");
                    assert!(output.contains("<redacted>"), $name);
                    assert!(!output.contains(SAMPLE), $name);
                    assert!(!output.contains("173"), $name);
                })*
            }
        };
    }

    redacted_messages!(test_messages);
}
