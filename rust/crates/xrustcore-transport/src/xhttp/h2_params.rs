//! The XHTTP protobuf carries JSON for net/http.HTTP2Config. Go matches
//! field names case-insensitively and uses nanoseconds for time.Duration.

use std::time::Duration;

use serde_json::Value;

use super::{InvalidConfig, TransportError, UnsupportedSetting};

#[derive(Default)]
pub(super) struct Params {
    pub streams: Option<u32>,
    pub decoder_table: Option<u32>,
    pub frame: Option<u32>,
    pub connection_window: Option<u32>,
    pub stream_window: Option<u32>,
    pub send_ping: Option<Duration>,
    pub ping_timeout: Option<Duration>,
}

impl Params {
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, TransportError> {
        let mut params = Self::default();
        if bytes.is_empty() {
            return Ok(params);
        }
        let invalid = || InvalidConfig("invalid XHTTP h2Params");
        let value: Value = serde_json::from_slice(bytes).map_err(|_| invalid())?;
        if value.is_null() {
            return Ok(params);
        }
        for (key, value) in value.as_object().ok_or_else(invalid)? {
            if value.is_null() {
                continue;
            }
            let size = |min, max| {
                let n = value.as_i64().ok_or_else(invalid)?;
                match n {
                    0 => Ok(None),
                    n if (min..=max).contains(&n) => Ok(Some(n as u32)),
                    _ => Err(invalid()),
                }
            };
            let duration = || match value.as_i64().ok_or_else(invalid)? {
                0 => Ok(None),
                n if n > 0 => Ok(Some(Duration::from_nanos(n as u64))),
                _ => Err(invalid()),
            };
            match key.to_ascii_lowercase().as_str() {
                "maxconcurrentstreams" => params.streams = size(1, u32::MAX.into())?,
                "maxdecoderheadertablesize" => params.decoder_table = size(1, u32::MAX.into())?,
                "maxreadframesize" => params.frame = size(16384, 16_777_215)?,
                "maxreceivebufferperconnection" => {
                    params.connection_window = size(65535, i32::MAX.into())?;
                }
                "maxreceivebufferperstream" => params.stream_window = size(1, i32::MAX.into())?,
                "sendpingtimeout" => params.send_ping = duration()?,
                "pingtimeout" => params.ping_timeout = duration()?,
                "maxencoderheadertablesize" | "writebytetimeout" => {
                    if value.as_i64() != Some(0) {
                        return Err(UnsupportedSetting("XHTTP h2Params encoder/write timeout"));
                    }
                }
                "permitprohibitedciphersuites" | "strictmaxconcurrentrequests" => {
                    if value.as_bool() != Some(false) {
                        return Err(UnsupportedSetting(
                            "XHTTP h2Params cipher/strict concurrency",
                        ));
                    }
                }
                "counterror" => return Err(invalid()),
                _ => {} // encoding/json ignores unknown fields
            }
        }
        Ok(params)
    }
}
