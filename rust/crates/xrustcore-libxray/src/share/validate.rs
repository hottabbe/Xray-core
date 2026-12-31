//! Outbound validation through the existing `xrustcore-config` builders.

use serde_json::{Value, json};
use xrustcore_config::{ConfigValue, build_config};

pub(crate) fn validate_outbound(outbound: &Value) -> Result<(), String> {
    let config = json!({"outbounds": [outbound]});
    build_config(&ConfigValue::Json(config))
        .map(|_| ())
        .map_err(|error| error.to_string())
}
