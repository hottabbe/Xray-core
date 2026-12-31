//! Pure ping batch parsing/preparation plus runtime hooks for Xray methods.
//!
//! `testXray`, `runXray`, `stopXray` and the network execution part of
//! `pingBatch` intentionally return `not implemented` until the Runtime
//! integration stage wires them to `xrustcore-runtime`.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use crate::share::validate_outbound;

pub const PING_DELAY_ERROR: i64 = 10000;
pub const PING_DELAY_TIMEOUT: i64 = 11000;
pub const MAX_PING_BATCH_CONFIGS: usize = 5;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PingBatchItem {
    pub xray_json: String,
    pub outbound_tag: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PingBatchResult {
    pub success: bool,
    pub delay: i64,
    pub error: String,
}

pub fn test_xray(_xray_json: &str) -> Result<(), String> {
    Err("not implemented".into())
}

pub fn run_xray(_xray_json: &str) -> Result<(), String> {
    Err("not implemented".into())
}

pub fn stop_xray() -> Result<(), String> {
    Err("not implemented".into())
}

pub fn get_xray_state() -> bool {
    false
}

pub fn xray_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Validates the batch envelope before any configuration is loaded.
pub fn validate_ping_batch_request(
    items: &[PingBatchItem],
    timeout: i64,
    target_url: &str,
) -> Result<(), String> {
    if items.is_empty() {
        return Err("ping batch configs are empty".into());
    }
    if items.len() > MAX_PING_BATCH_CONFIGS {
        return Err(format!(
            "ping batch contains more than {MAX_PING_BATCH_CONFIGS} configs"
        ));
    }
    if timeout <= 0 {
        return Err("ping batch timeout must be greater than zero".into());
    }
    if !valid_ping_url(target_url) {
        return Err("ping batch URL must be an absolute HTTP or HTTPS URL".into());
    }
    Ok(())
}

fn valid_ping_url(target_url: &str) -> bool {
    if target_url.is_empty() || target_url.bytes().any(|byte| byte <= 0x20 || byte == 0x7f) {
        return false;
    }
    let Some((scheme, rest)) = target_url.split_once("://") else {
        return false;
    };
    if scheme != "http" && scheme != "https" {
        return false;
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return false;
    }
    let host = match authority.rsplit_once('@') {
        Some((_, host)) => host,
        None => authority,
    };
    !(host.is_empty() || host.starts_with(':'))
}

/// Parses the JSONC Xray document and returns only its root `outbounds`.
pub fn read_ping_outbounds(xray_json: &str) -> Result<Vec<Value>, String> {
    if xray_json.is_empty() {
        return Err("ping Xray JSON is empty".into());
    }
    let stripped = xrustcore_config::strip_comments(xray_json.as_bytes())
        .map_err(|error| error.to_string())?;
    let mut stream = serde_json::Deserializer::from_slice(&stripped).into_iter::<Value>();
    let first = stream
        .next()
        .ok_or_else(|| "unexpected end of JSON input".to_string())?
        .map_err(|error| error.to_string())?;
    match stream.next() {
        None => {}
        Some(Ok(_)) => return Err("ping config contains multiple JSON values".into()),
        Some(Err(error)) => return Err(error.to_string()),
    }
    let config = match first {
        Value::Null => return Err("ping config has no outbounds".into()),
        Value::Object(config) => config,
        _ => return Err("invalid ping config".into()),
    };
    let outbounds = match get_ci(&config, "outbounds") {
        None | Some(Value::Null) => return Err("ping config has no outbounds".into()),
        Some(Value::Array(outbounds)) => outbounds,
        Some(_) => return Err("invalid outbounds".into()),
    };
    if outbounds.is_empty() {
        return Err("ping config has no outbounds".into());
    }
    let mut result = Vec::with_capacity(outbounds.len());
    for outbound in outbounds {
        match outbound {
            Value::Null => result.push(Value::Object(Default::default())),
            Value::Object(map) => result.push(Value::Object(map.clone())),
            _ => return Err("invalid outbound".into()),
        }
    }
    Ok(result)
}

fn get_ci<'a>(map: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a Value> {
    if let Some(value) = map.get(key) {
        return Some(value);
    }
    map.iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| value)
}

fn tag_of(outbound: &Value) -> Result<String, String> {
    let Some(map) = outbound.as_object() else {
        return Ok(String::new());
    };
    match get_ci(map, "tag") {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(tag)) => Ok(tag.clone()),
        Some(_) => Err("invalid outbound tag".into()),
    }
}

fn dialer_proxy_of(outbound: &Value) -> Result<String, String> {
    let Some(map) = outbound.as_object() else {
        return Ok(String::new());
    };
    let Some(stream) = get_ci(map, "streamSettings") else {
        return Ok(String::new());
    };
    if stream.is_null() {
        return Ok(String::new());
    }
    let Some(stream) = stream.as_object() else {
        return Ok(String::new());
    };
    let Some(sockopt) = get_ci(stream, "sockopt") else {
        return Ok(String::new());
    };
    if sockopt.is_null() {
        return Ok(String::new());
    }
    let Some(sockopt) = sockopt.as_object() else {
        return Ok(String::new());
    };
    match get_ci(sockopt, "dialerProxy") {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(value)) => Ok(value.clone()),
        Some(_) => Err("invalid dialerProxy".into()),
    }
}

fn set_ci(map: &mut serde_json::Map<String, Value>, canonical: &str, value: Value) {
    if let Some(existing) = map.get_mut(canonical) {
        *existing = value;
        return;
    }
    if let Some(found) = map
        .keys()
        .find(|key| key.eq_ignore_ascii_case(canonical))
        .cloned()
    {
        map.remove(&found);
    }
    map.insert(canonical.to_owned(), value);
}

fn get_mut_ci<'a>(map: &'a mut serde_json::Map<String, Value>, key: &str) -> Option<&'a mut Value> {
    if map.contains_key(key) {
        return map.get_mut(key);
    }
    let found = map
        .keys()
        .find(|name| name.eq_ignore_ascii_case(key))
        .cloned()?;
    map.get_mut(&found)
}

pub fn prepare_ping_outbounds(
    outbounds: &[Value],
    requested_tag: &str,
    item_index: usize,
) -> Result<(Vec<Value>, String), String> {
    if outbounds.is_empty() {
        return Err("ping config has no outbounds".into());
    }
    let tags: Vec<String> = outbounds.iter().map(tag_of).collect::<Result<_, _>>()?;
    let deps: Vec<String> = outbounds
        .iter()
        .map(dialer_proxy_of)
        .collect::<Result<_, _>>()?;

    let mut tag_indexes: HashMap<String, usize> = HashMap::new();
    let mut duplicate_tags: HashSet<String> = HashSet::new();
    for (index, tag) in tags.iter().enumerate() {
        if tag.is_empty() {
            continue;
        }
        if tag_indexes.contains_key(tag) {
            duplicate_tags.insert(tag.clone());
        } else {
            tag_indexes.insert(tag.clone(), index);
        }
    }

    let mut target_index = 0usize;
    if !requested_tag.is_empty() {
        if duplicate_tags.contains(requested_tag) {
            return Err(format!("duplicate outbound tag {requested_tag:?}"));
        }
        target_index = *tag_indexes
            .get(requested_tag)
            .ok_or_else(|| format!("outbound tag {requested_tag:?} not found"))?;
    } else if let Some(&proxy_index) = tag_indexes.get("proxy") {
        if duplicate_tags.contains("proxy") {
            return Err("duplicate outbound tag \"proxy\"".into());
        }
        target_index = proxy_index;
    }

    let mut states = vec![0u8; outbounds.len()];
    let mut selected = Vec::new();
    visit_ping_outbound(
        target_index,
        &tags,
        &deps,
        &tag_indexes,
        &duplicate_tags,
        &mut states,
        &mut selected,
    )?;

    let mut namespaced = HashMap::new();
    for (order, &index) in selected.iter().enumerate() {
        namespaced.insert(index, format!("__libxray_ping_{item_index}_{order}"));
    }
    let target_namespaced = namespaced
        .get(&target_index)
        .cloned()
        .expect("target outbound was selected");

    let mut prepared = Vec::with_capacity(selected.len());
    for &index in &selected {
        let mut outbound = outbounds[index].as_object().cloned().unwrap_or_default();
        set_ci(
            &mut outbound,
            "tag",
            Value::String(namespaced[&index].clone()),
        );
        if !deps[index].is_empty() {
            let dependency_index = tag_indexes[&deps[index]];
            let dependency_tag = namespaced[&dependency_index].clone();
            if let Some(stream) = get_mut_ci(&mut outbound, "streamSettings")
                && let Some(stream) = stream.as_object_mut()
                && let Some(sockopt) = get_mut_ci(stream, "sockopt")
                && let Some(sockopt) = sockopt.as_object_mut()
            {
                set_ci(sockopt, "dialerProxy", Value::String(dependency_tag));
            }
        }
        let value = Value::Object(outbound);
        validate_outbound(&value)
            .map_err(|error| format!("failed to build outbound {:?}: {error}", tags[index]))?;
        prepared.push(value);
    }
    Ok((prepared, target_namespaced))
}

fn visit_ping_outbound(
    index: usize,
    tags: &[String],
    deps: &[String],
    tag_indexes: &HashMap<String, usize>,
    duplicate_tags: &HashSet<String>,
    states: &mut [u8],
    selected: &mut Vec<usize>,
) -> Result<(), String> {
    match states[index] {
        1 => {
            return Err(format!(
                "outbound dependency cycle detected at tag {:?}",
                tags[index]
            ));
        }
        2 => return Ok(()),
        _ => {}
    }
    states[index] = 1;
    selected.push(index);
    if !deps[index].is_empty() {
        let dependency_tag = &deps[index];
        if duplicate_tags.contains(dependency_tag) {
            return Err(format!(
                "outbound {:?} depends on duplicate outbound tag {:?}",
                tags[index], dependency_tag
            ));
        }
        let Some(&dependency_index) = tag_indexes.get(dependency_tag) else {
            return Err(format!(
                "outbound {:?} depends on missing outbound {:?}",
                tags[index], dependency_tag
            ));
        };
        visit_ping_outbound(
            dependency_index,
            tags,
            deps,
            tag_indexes,
            duplicate_tags,
            states,
            selected,
        )?;
    }
    states[index] = 2;
    Ok(())
}

/// Runs the pure part of a ping batch.  Invalid configurations produce their
/// per-item errors; valid configurations require the runtime stage and return
/// `not implemented`.
pub fn ping_batch(
    items: &[PingBatchItem],
    timeout: i64,
    target_url: &str,
) -> Result<Vec<PingBatchResult>, String> {
    validate_ping_batch_request(items, timeout, target_url)?;
    let mut results = vec![
        PingBatchResult {
            success: false,
            delay: PING_DELAY_ERROR,
            error: String::new(),
        };
        items.len()
    ];
    let mut prepared_any = false;
    for (index, item) in items.iter().enumerate() {
        let outcome = read_ping_outbounds(&item.xray_json)
            .and_then(|outbounds| prepare_ping_outbounds(&outbounds, &item.outbound_tag, index));
        match outcome {
            Ok((_prepared, _target)) => prepared_any = true,
            Err(error) => {
                results[index] = PingBatchResult {
                    success: false,
                    delay: PING_DELAY_ERROR,
                    error,
                };
            }
        }
    }
    if !prepared_any {
        return Ok(results);
    }
    Err("not implemented".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_ping_batch_requests() {
        let one = vec![PingBatchItem::default()];
        assert_eq!(
            validate_ping_batch_request(&[], 1, "https://example.com").unwrap_err(),
            "ping batch configs are empty"
        );
        assert!(
            validate_ping_batch_request(&one, 1, "example.com")
                .unwrap_err()
                .contains("absolute HTTP")
        );
        let six = vec![PingBatchItem::default(); 6];
        assert!(
            validate_ping_batch_request(&six, 1, "https://example.com")
                .unwrap_err()
                .contains("more than 5 configs")
        );
        assert!(validate_ping_batch_request(&one, 0, "https://example.com").is_err());
        assert!(validate_ping_batch_request(&one, 1, "ftp://example.com").is_err());
        assert!(validate_ping_batch_request(&one, 1, "https://").is_err());
        assert!(validate_ping_batch_request(&one, 1, "https://example.com").is_ok());
        let five = vec![PingBatchItem::default(); 5];
        assert!(validate_ping_batch_request(&five, 1, "http://127.0.0.1/p").is_ok());
    }

    #[test]
    fn reads_ping_outbounds_and_ignores_other_root_fields() {
        let outbounds = read_ping_outbounds(
            r#"{
                // These fields are deliberately invalid for the full Xray schema.
                "inbounds": "ignored",
                "routing": 42,
                "dns": false,
                "outbounds": [
                    {"protocol": "freedom", "tag": "proxy"}
                ]
            }"#,
        )
        .unwrap();
        assert_eq!(outbounds.len(), 1);
        assert_eq!(outbounds[0]["tag"], "proxy");
        assert_eq!(
            read_ping_outbounds("").unwrap_err(),
            "ping Xray JSON is empty"
        );
        assert!(!read_ping_outbounds("not JSON").unwrap_err().is_empty());
        assert!(
            read_ping_outbounds("{}{}")
                .unwrap_err()
                .contains("multiple JSON values")
        );
        assert_eq!(
            read_ping_outbounds(r#"{"outbounds":[]}"#).unwrap_err(),
            "ping config has no outbounds"
        );
    }

    #[test]
    fn prepare_selects_dependencies_and_rewrites_dialer_proxy() {
        let outbounds: Vec<Value> = serde_json::from_value(json!([
            {"protocol":"blackhole","tag":"unused"},
            {"protocol":"not-a-protocol","tag":"unused"},
            {
                "protocol":"freedom",
                "tag":"proxy",
                "streamSettings":{"sockopt":{"dialerProxy":"fragment"}}
            },
            {"protocol":"freedom","tag":"fragment"}
        ]))
        .unwrap();
        let (prepared, target) = prepare_ping_outbounds(&outbounds, "", 7).unwrap();
        assert_eq!(prepared.len(), 2);
        assert_eq!(target, "__libxray_ping_7_0");
        assert_eq!(prepared[0]["tag"], target);
        assert_eq!(prepared[1]["tag"], "__libxray_ping_7_1");
        assert_eq!(
            prepared[0]["streamSettings"]["sockopt"]["dialerProxy"],
            prepared[1]["tag"]
        );
    }

    #[test]
    fn prepare_rejects_proxy_settings_and_dependency_errors() {
        let outbounds = read_ping_outbounds(
            r#"{"outbounds":[
                {"protocol":"freedom","tag":"proxy","proxySettings":{"tag":"transport"}},
                {"protocol":"freedom","tag":"transport"}
            ]}"#,
        )
        .unwrap();
        let error = prepare_ping_outbounds(&outbounds, "proxy", 1).unwrap_err();
        assert!(error.contains("proxySettings"), "{error}");

        let cycle: Vec<Value> = serde_json::from_value(json!([
            {"protocol":"freedom","tag":"proxy","streamSettings":{"sockopt":{"dialerProxy":"next"}}},
            {"protocol":"freedom","tag":"next","streamSettings":{"sockopt":{"dialerProxy":"proxy"}}}
        ]))
        .unwrap();
        let error = prepare_ping_outbounds(&cycle, "", 0).unwrap_err();
        assert!(error.contains("cycle"), "{error}");

        let missing: Vec<Value> = serde_json::from_value(json!([
            {"protocol":"freedom","tag":"proxy","streamSettings":{"sockopt":{"dialerProxy":"gone"}}}
        ]))
        .unwrap();
        assert!(
            prepare_ping_outbounds(&missing, "", 0)
                .unwrap_err()
                .contains("missing outbound")
        );
        let duplicate: Vec<Value> = serde_json::from_value(json!([
            {"protocol":"freedom","tag":"proxy"},
            {"protocol":"freedom","tag":"proxy"}
        ]))
        .unwrap();
        assert!(
            prepare_ping_outbounds(&duplicate, "proxy", 0)
                .unwrap_err()
                .contains("duplicate")
        );
        assert!(
            prepare_ping_outbounds(&duplicate, "other", 0)
                .unwrap_err()
                .contains("not found")
        );
    }

    #[test]
    fn ping_batch_keeps_per_item_errors_in_order() {
        let results = ping_batch(
            &[
                PingBatchItem {
                    xray_json: "not JSON".into(),
                    outbound_tag: String::new(),
                },
                PingBatchItem {
                    xray_json: r#"{"outbounds":[]}"#.into(),
                    outbound_tag: String::new(),
                },
            ],
            1,
            "https://example.com",
        )
        .unwrap();
        assert_eq!(results.len(), 2);
        for result in &results {
            assert!(!result.success);
            assert_eq!(result.delay, PING_DELAY_ERROR);
            assert!(!result.error.is_empty());
        }
        assert_eq!(results[1].error, "ping config has no outbounds");
        let valid = ping_batch(
            &[PingBatchItem {
                xray_json: r#"{"outbounds":[{"protocol":"freedom","tag":"proxy"}]}"#.into(),
                outbound_tag: String::new(),
            }],
            1,
            "https://example.com",
        );
        assert_eq!(valid.unwrap_err(), "not implemented");
    }

    #[test]
    fn runtime_stubs_return_not_implemented() {
        assert_eq!(test_xray("{}").unwrap_err(), "not implemented");
        assert_eq!(run_xray("{}").unwrap_err(), "not implemented");
        assert_eq!(stop_xray().unwrap_err(), "not implemented");
        assert!(!get_xray_state());
        assert!(!xray_version().is_empty());
    }
}
