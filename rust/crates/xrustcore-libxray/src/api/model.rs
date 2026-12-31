//! Typed invoke API v3 request/response models mirroring `invoke_model.go`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::xray::PingBatchResult;

pub const LIB_XRAY_API_VERSION: i32 = 3;

fn is_empty_string(text: &str) -> bool {
    text.is_empty()
}

fn is_empty_vec<T>(values: &[T]) -> bool {
    values.is_empty()
}

fn is_zero_i64(value: &i64) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct LibXrayInvokeRequest {
    #[serde(skip_serializing_if = "is_zero_i32")]
    pub api_version: i32,
    #[serde(skip_serializing_if = "is_empty_string")]
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
}

fn is_zero_i32(value: &i32) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct GetFreePortsRequest {
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub count: i64,
    #[serde(skip_serializing_if = "is_empty_vec")]
    pub exclude_ports: Vec<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GetFreePortsResponse {
    #[serde(skip_serializing_if = "is_empty_vec")]
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct AgeDecryptConfig {
    #[serde(skip_serializing_if = "is_empty_string")]
    pub secret_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct DecodeSubscriptionTextRequest {
    #[serde(skip_serializing_if = "is_empty_string")]
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age: Option<AgeDecryptConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DecodeSubscriptionTextResponse {
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct ConvertShareLinksToXrayJsonRequest {
    #[serde(skip_serializing_if = "is_empty_string")]
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age: Option<AgeDecryptConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct GenerateAgeKeyPairRequest {
    #[serde(skip_serializing_if = "is_empty_string")]
    pub key_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct GenerateAgeKeyPairResponse {
    #[serde(skip_serializing_if = "is_empty_string")]
    pub secret_key: String,
    #[serde(skip_serializing_if = "is_empty_string")]
    pub public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct ConvertXrayJsonToShareLinksRequest {
    #[serde(skip_serializing_if = "is_empty_string")]
    pub xray_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConvertXrayJsonToShareLinksResponse {
    #[serde(skip_serializing_if = "is_empty_string")]
    pub links: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct CountGeoDataRequest {
    #[serde(skip_serializing_if = "is_empty_string")]
    pub name: String,
    #[serde(skip_serializing_if = "is_empty_string")]
    pub geo_type: String,
    #[serde(skip_serializing_if = "is_empty_string")]
    pub dat_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct PingBatchRequest {
    #[serde(skip_serializing_if = "is_empty_vec")]
    pub configs: Vec<PingBatchItemRequest>,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub timeout: i64,
    #[serde(skip_serializing_if = "is_empty_string")]
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct PingBatchItemRequest {
    #[serde(skip_serializing_if = "is_empty_string")]
    pub xray_json: String,
    #[serde(skip_serializing_if = "is_empty_string")]
    pub outbound_tag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PingBatchResponse {
    #[serde(skip_serializing_if = "is_empty_vec")]
    pub results: Vec<PingBatchItemResponse>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PingBatchItemResponse {
    pub success: bool,
    pub delay: i64,
    #[serde(skip_serializing_if = "is_empty_string")]
    pub error: String,
}

impl From<PingBatchResult> for PingBatchItemResponse {
    fn from(result: PingBatchResult) -> Self {
        Self {
            success: result.success,
            delay: result.delay,
            error: result.error,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct RunXrayRequest {
    #[serde(skip_serializing_if = "is_empty_string")]
    pub xray_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct TestXrayRequest {
    #[serde(skip_serializing_if = "is_empty_string")]
    pub xray_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct XrayVersionResponse {
    #[serde(skip_serializing_if = "is_empty_string")]
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GetXrayStateResponse {
    pub running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InvokeResponse {
    pub success: bool,
    pub data: Value,
    pub error: String,
}
