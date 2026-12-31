//! The XHTTP protobuf carries JSON for net/http.HTTP2Config. Go matches
//! field names case-insensitively and uses nanoseconds for time.Duration.
//! Object members are processed in document order, including duplicate and
//! differently-cased keys; JSON null leaves the corresponding Go field at
//! its zero value.

use std::{fmt, time::Duration};

use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, Visitor},
};
use serde_json::Value;

use super::{InvalidConfig, TransportError};

// net/http/internal/http2 validates these ranges in setConfigDefaults and
// substitutes the default for any value outside them (including zero and
// negative values). We represent "default" as None.
const MAX_INT32: i64 = i32::MAX as i64;
const MIN_FRAME_SIZE: i64 = 16_384;
const MAX_FRAME_SIZE: i64 = 16_777_215;
const MIN_CONNECTION_WINDOW: i64 = 65_535;

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Params {
    pub streams: Option<u32>,
    /// Go sets the HPACK encoder table limit to this value, but h2 0.4.x
    /// hardcodes its encoder limit at 4096 and exposes no builder hook.
    #[allow(
        dead_code,
        reason = "parsed and normalized for Go config parity; h2 0.4 has no encoder table-size API"
    )]
    pub encoder_table: Option<u32>,
    pub decoder_table: Option<u32>,
    pub frame: Option<u32>,
    pub connection_window: Option<u32>,
    pub stream_window: Option<u32>,
    pub send_ping: Option<Duration>,
    pub ping_timeout: Option<Duration>,
    pub write_byte_timeout: Option<Duration>,
    pub permit_prohibited_cipher_suites: bool,
    pub strict_max_concurrent_requests: bool,
}

impl Params {
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, TransportError> {
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        serde_json::from_slice(bytes).map_err(|_| InvalidConfig("invalid XHTTP h2Params"))
    }
}

fn integer(value: &Value) -> Result<i64, ()> {
    if let Some(n) = value.as_i64() {
        return Ok(n);
    }
    // serde_json stores integer -0 as a negative-zero float; Go accepts it
    // as integer 0.
    if value
        .as_f64()
        .is_some_and(|n| n == 0.0 && n.is_sign_negative())
    {
        return Ok(0);
    }
    Err(())
}

fn size(value: &Value, min: i64, max: i64) -> Result<Option<u32>, ()> {
    let n = integer(value)?;
    Ok((min..=max).contains(&n).then_some(n as u32))
}

// Go accepts negative durations at JSON decode time. PingTimeout is reset by
// setConfigDefaults; SendPingTimeout is only used when positive by the server
// (and disabled by our client); WriteByteTimeout explicitly treats zero and
// negative as "no timeout". The other timeouts likewise disable on <= 0.
fn duration(value: &Value) -> Result<Option<Duration>, ()> {
    let n = integer(value)?;
    Ok((n > 0).then(|| Duration::from_nanos(n as u64)))
}

fn boolean(value: &Value) -> Result<bool, ()> {
    value.as_bool().ok_or(())
}

impl Params {
    fn apply(&mut self, key: &str, value: &Value) -> Result<(), ()> {
        if value.is_null() {
            // encoding/json ignores null for every non-pointer scalar/func.
            return Ok(());
        }
        if key.eq_ignore_ascii_case("maxConcurrentStreams") {
            self.streams = size(value, 1, MAX_INT32)?;
        } else if key.eq_ignore_ascii_case("strictMaxConcurrentRequests") {
            self.strict_max_concurrent_requests = boolean(value)?;
        } else if key.eq_ignore_ascii_case("maxDecoderHeaderTableSize") {
            self.decoder_table = size(value, 1, MAX_INT32)?;
        } else if key.eq_ignore_ascii_case("maxEncoderHeaderTableSize") {
            self.encoder_table = size(value, 1, MAX_INT32)?;
        } else if key.eq_ignore_ascii_case("maxReadFrameSize") {
            self.frame = size(value, MIN_FRAME_SIZE, MAX_FRAME_SIZE)?;
        } else if key.eq_ignore_ascii_case("maxReceiveBufferPerConnection") {
            self.connection_window = size(value, MIN_CONNECTION_WINDOW, MAX_INT32)?;
        } else if key.eq_ignore_ascii_case("maxReceiveBufferPerStream") {
            self.stream_window = size(value, 1, MAX_INT32)?;
        } else if key.eq_ignore_ascii_case("sendPingTimeout") {
            self.send_ping = duration(value)?;
        } else if key.eq_ignore_ascii_case("pingTimeout") {
            self.ping_timeout = duration(value)?;
        } else if key.eq_ignore_ascii_case("writeByteTimeout") {
            self.write_byte_timeout = duration(value)?;
        } else if key.eq_ignore_ascii_case("permitProhibitedCipherSuites") {
            self.permit_prohibited_cipher_suites = boolean(value)?;
        } else if key.eq_ignore_ascii_case("countError") {
            // HTTP2Config.CountError is a func(string); null is ignored above
            // and every JSON value is a type error.
            return Err(());
        }
        // encoding/json ignores unknown fields once their value is parsed.
        Ok(())
    }
}

impl<'de> Deserialize<'de> for Params {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ParamsVisitor)
    }
}

struct ParamsVisitor;

impl<'de> Visitor<'de> for ParamsVisitor {
    type Value = Params;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object or null")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Params, E> {
        Ok(Params::default())
    }

    fn visit_none<E: de::Error>(self) -> Result<Params, E> {
        Ok(Params::default())
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Params, D::Error> {
        Params::deserialize(deserializer)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Params, A::Error> {
        let mut params = Params::default();
        while let Some(key) = map.next_key::<String>()? {
            let value: Value = map.next_value()?;
            params
                .apply(&key, &value)
                .map_err(|()| de::Error::custom("invalid XHTTP h2Params"))?;
        }
        Ok(params)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_fields_case_insensitively() {
        let params = Params::parse(
            br#"{
                "MaxConcurrentStreams": 7,
                "strictmaxconcurrentrequests": true,
                "MaxDecoderHeaderTableSize": 2048,
                "maxEncoderHeaderTableSize": 8192,
                "MaxReadFrameSize": 32768,
                "MaxReceiveBufferPerConnection": 65536,
                "MaxReceiveBufferPerStream": 123456,
                "SendPingTimeout": 1000,
                "PingTimeout": 2000,
                "WriteByteTimeout": 3000,
                "PermitProhibitedCipherSuites": true,
                "unknownField": {"anything": [1, 2, 3]}
            }"#,
        )
        .unwrap();
        assert_eq!(params.streams, Some(7));
        assert!(params.strict_max_concurrent_requests);
        assert_eq!(params.decoder_table, Some(2048));
        assert_eq!(params.encoder_table, Some(8192));
        assert_eq!(params.frame, Some(32768));
        assert_eq!(params.connection_window, Some(65536));
        assert_eq!(params.stream_window, Some(123456));
        assert_eq!(params.send_ping, Some(Duration::from_nanos(1000)));
        assert_eq!(params.ping_timeout, Some(Duration::from_nanos(2000)));
        assert_eq!(params.write_byte_timeout, Some(Duration::from_nanos(3000)));
        assert!(params.permit_prohibited_cipher_suites);
    }

    #[test]
    fn empty_and_null_are_defaults_and_unknown_fields_are_ignored() {
        assert_eq!(Params::parse(b"").unwrap(), Params::default());
        assert_eq!(Params::parse(b"null").unwrap(), Params::default());
        assert_eq!(
            Params::parse(br#"{"unknown":1,"countError":null,"writeByteTimeout":null}"#).unwrap(),
            Params::default()
        );
    }

    #[test]
    fn normalization_matches_go_set_config_defaults() {
        let params = Params::parse(
            br#"{
                "maxConcurrentStreams": 0,
                "maxDecoderHeaderTableSize": -1,
                "maxEncoderHeaderTableSize": 2147483648,
                "maxReadFrameSize": 16383,
                "maxReceiveBufferPerConnection": 65534,
                "maxReceiveBufferPerStream": 2147483648,
                "sendPingTimeout": -5,
                "pingTimeout": 0,
                "writeByteTimeout": -5
            }"#,
        )
        .unwrap();
        assert_eq!(
            params,
            Params {
                streams: None,
                decoder_table: None,
                encoder_table: None,
                frame: None,
                connection_window: None,
                stream_window: None,
                send_ping: None,
                ping_timeout: None,
                write_byte_timeout: None,
                ..Default::default()
            }
        );
        let params = Params::parse(
            br#"{
                "maxConcurrentStreams": 2147483647,
                "maxEncoderHeaderTableSize": 1,
                "maxReadFrameSize": 16777215,
                "maxReceiveBufferPerConnection": 65535,
                "maxReceiveBufferPerStream": 2147483647,
                "pingTimeout": 9223372036854775807,
                "writeByteTimeout": 1
            }"#,
        )
        .unwrap();
        assert_eq!(params.streams, Some(i32::MAX as u32));
        assert_eq!(params.encoder_table, Some(1));
        assert_eq!(params.frame, Some(16_777_215));
        assert_eq!(params.connection_window, Some(65_535));
        assert_eq!(params.stream_window, Some(i32::MAX as u32));
        assert_eq!(
            params.ping_timeout,
            Some(Duration::from_nanos(i64::MAX as u64))
        );
        assert_eq!(params.write_byte_timeout, Some(Duration::from_nanos(1)));
        assert_eq!(
            Params::parse(br#"{"writeByteTimeout":-0,"maxEncoderHeaderTableSize":-0}"#).unwrap(),
            Params::default()
        );
        assert_eq!(
            Params::parse(br#"{"MaxReadFrameSize":128}"#).unwrap().frame,
            None
        );
    }

    #[test]
    fn duplicate_and_case_variant_keys_follow_document_order() {
        let params = Params::parse(
            br#"{"MaxConcurrentStreams":1,"maxconcurrentstreams":2,"MaxConcurrentStreams":3}"#,
        )
        .unwrap();
        assert_eq!(params.streams, Some(3));

        let params =
            Params::parse(br#"{"MaxConcurrentStreams":1,"MaxConcurrentStreams":null}"#).unwrap();
        assert_eq!(params.streams, Some(1));

        let params = Params::parse(br#"{"writeByteTimeout":100,"writebytetimeout":null}"#).unwrap();
        assert_eq!(params.write_byte_timeout, Some(Duration::from_nanos(100)));

        let params =
            Params::parse(br#"{"maxEncoderHeaderTableSize":100,"maxencoderheadertablesize":-1}"#)
                .unwrap();
        assert_eq!(params.encoder_table, None);

        let params = Params::parse(
            br#"{"permitProhibitedCipherSuites":true,"permitprohibitedciphersuites":false}"#,
        )
        .unwrap();
        assert!(!params.permit_prohibited_cipher_suites);
    }

    #[test]
    fn rejects_go_json_type_mismatches_and_malformed_input() {
        for input in [
            &br#"{"maxEncoderHeaderTableSize":"1"}"#[..],
            br#"{"maxEncoderHeaderTableSize":1.5}"#,
            br#"{"maxEncoderHeaderTableSize":1.0}"#,
            br#"{"maxEncoderHeaderTableSize":1e2}"#,
            br#"{"maxEncoderHeaderTableSize":9223372036854775808}"#,
            br#"{"writeByteTimeout":"1"}"#,
            br#"{"writeByteTimeout":1.5}"#,
            br#"{"writeByteTimeout":1e9}"#,
            br#"{"writeByteTimeout":9223372036854775808}"#,
            br#"{"maxConcurrentStreams":true}"#,
            br#"{"permitProhibitedCipherSuites":1}"#,
            br#"{"permitProhibitedCipherSuites":"true"}"#,
            br#"{"strictMaxConcurrentRequests":"true"}"#,
            br#"{"strictMaxConcurrentRequests":0}"#,
            br#"{"countError":"x"}"#,
            br#"{"countError":1}"#,
            br#"{"countError":{}}"#,
            br#"{"countError":[]}"#,
            br#"{"countError":false}"#,
            br#"[]"#,
            br#"123"#,
            br#""string""#,
            br#"true"#,
            b" ",
            b"{",
            b"{} trailing",
        ] {
            assert!(Params::parse(input).is_err(), "{input:?}");
        }
    }
}
