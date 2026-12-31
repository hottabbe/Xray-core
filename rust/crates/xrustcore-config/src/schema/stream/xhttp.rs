use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use xrustcore_proto::xray::transport::internet::splithttp::{Config, RangeConfig, XmuxConfig};
use xrustcore_util::PlatformEnv;

use super::{
    Context, Result, Stream,
    common::{Range, decode, with_default},
    invalid,
};

#[derive(Default, Deserialize, Serialize, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Xmux {
    max_concurrency: Range,
    max_connections: Range,
    c_max_reuse_times: Range,
    h_max_request_times: Range,
    h_max_reusable_secs: Range,
    h_keep_alive_period: i64,
}

fn range(value: Range) -> RangeConfig {
    let (from, to) = value.bounds();
    RangeConfig { from, to }
}

impl Xmux {
    pub(super) fn build(mut self, connections: i32, xhttp: bool) -> Result<XmuxConfig> {
        if self.max_connections.bounds().1 > 0 && self.max_concurrency.bounds().1 > 0 {
            return Err(invalid(
                "maxConnections cannot be specified together with maxConcurrency",
            ));
        }
        if self == Self::default() {
            self.max_connections = Range(connections, connections);
            self.h_max_reusable_secs = Range(1800, 3000);
            if xhttp {
                self.h_max_request_times = Range(600, 900);
            }
        }
        Ok(XmuxConfig {
            max_concurrency: Some(range(self.max_concurrency)),
            max_connections: Some(range(self.max_connections)),
            c_max_reuse_times: Some(range(self.c_max_reuse_times)),
            h_max_request_times: Some(range(self.h_max_request_times)),
            h_max_reusable_secs: Some(range(self.h_max_reusable_secs)),
            h_keep_alive_period: self.h_keep_alive_period,
        })
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Xhttp {
    host: String,
    path: String,
    mode: String,
    headers: Option<HashMap<String, String>>,
    x_padding_bytes: Range,
    x_padding_obfs_mode: bool,
    x_padding_key: String,
    x_padding_header: String,
    x_padding_placement: String,
    x_padding_method: String,
    #[serde(rename = "uplinkHTTPMethod")]
    uplink_http_method: String,
    #[serde(rename = "sessionIDPlacement")]
    session_id_placement: String,
    #[serde(rename = "sessionIDKey")]
    session_id_key: String,
    #[serde(rename = "sessionIDTable")]
    session_id_table: String,
    #[serde(rename = "sessionIDLength")]
    session_id_length: Range,
    seq_placement: String,
    seq_key: String,
    uplink_data_placement: String,
    uplink_data_key: String,
    uplink_chunk_size: Range,
    #[serde(rename = "noGRPCHeader")]
    no_grpc_header: bool,
    #[serde(rename = "noSSEHeader")]
    no_sse_header: bool,
    sc_max_each_post_bytes: Range,
    sc_min_posts_interval_ms: Range,
    sc_max_buffered_posts: i64,
    sc_stream_up_server_secs: Range,
    server_max_header_bytes: i32,
    xmux: Xmux,
    download_settings: Option<Value>,
    h2_params: Option<Value>,
    extra: Option<Value>,
}

impl Xhttp {
    pub(super) fn build(
        mut self,
        platform: &PlatformEnv,
        env: &mut HashMap<String, String>,
        depth: usize,
    ) -> Result<Config> {
        if let Some(raw) = self.extra.take() {
            let mut extra: Self = decode(&raw)?;
            extra.host = self.host;
            extra.path = self.path;
            extra.mode = self.mode;
            self = extra;
        }
        let mode = with_default(&self.mode, "auto");
        if !matches!(
            mode.as_str(),
            "auto" | "packet-up" | "stream-up" | "stream-one"
        ) {
            return Err(invalid(format!("unsupported mode: {mode}")));
        }
        let headers = self.headers.unwrap_or_default();
        if headers.keys().any(|k| k.eq_ignore_ascii_case("host")) {
            return Err(invalid("\"headers\" can't contain \"host\""));
        }
        if self.x_padding_bytes != Range::default() && self.x_padding_bytes.bounds().0 <= 0 {
            return Err(invalid("xPaddingBytes cannot be disabled"));
        }
        let x_padding_placement = with_default(&self.x_padding_placement, "queryInHeader");
        if !matches!(
            x_padding_placement.as_str(),
            "cookie" | "header" | "query" | "queryInHeader"
        ) {
            return Err(invalid("unsupported padding placement"));
        }
        let x_padding_method = with_default(&self.x_padding_method, "repeat-x");
        if !matches!(x_padding_method.as_str(), "repeat-x" | "tokenish") {
            return Err(invalid("unsupported padding method"));
        }
        let uplink_data_placement = with_default(&self.uplink_data_placement, "auto");
        let uplink_data_key = with_default(
            &self.uplink_data_key,
            match uplink_data_placement.as_str() {
                "body" => "",
                "auto" => "X-Data",
                "cookie" if mode == "packet-up" => "x_data",
                "header" if mode == "packet-up" => "X-Data",
                "cookie" | "header" => {
                    return Err(invalid(format!(
                        "UplinkDataPlacement can be {uplink_data_placement} only in packet-up mode"
                    )));
                }
                _ => {
                    return Err(invalid(format!(
                        "unsupported uplink data placement: {uplink_data_placement}"
                    )));
                }
            },
        );
        let uplink_http_method =
            with_default(&self.uplink_http_method, "POST").to_ascii_uppercase();
        if uplink_http_method == "GET" && mode != "packet-up" {
            return Err(invalid(
                "uplinkHTTPMethod can be GET only in packet-up mode",
            ));
        }
        let session_id_placement = with_default(&self.session_id_placement, "path");
        let session_id_key = with_default(
            &self.session_id_key,
            match session_id_placement.as_str() {
                "path" => "",
                "header" => "X-Session",
                "query" | "cookie" => "x_session",
                _ => return Err(invalid("unsupported session placement")),
            },
        );
        let seq_placement = with_default(&self.seq_placement, "path");
        let seq_key = with_default(
            &self.seq_key,
            match seq_placement.as_str() {
                "path" => "",
                "header" => "X-Seq",
                "query" | "cookie" => "x_seq",
                _ => return Err(invalid("unsupported seq placement")),
            },
        );
        if !self.session_id_table.is_empty() {
            self.session_id_table =
                session_table(&self.session_id_table, self.session_id_length)?.into();
        }
        if self.server_max_header_bytes < 0 {
            return Err(invalid("invalid negative value of maxHeaderBytes"));
        }
        if self.sc_max_each_post_bytes != Range::default()
            && self.sc_max_each_post_bytes.bounds().0 <= 0
        {
            return Err(invalid("`scMaxEachPostBytes` must be greater than 0"));
        }
        let xmux = Some(self.xmux.build(3, true)?);
        let download_settings = if let Some(raw) = self.download_settings {
            if mode == "stream-one" {
                return Err(invalid(
                    "Can not use \"downloadSettings\" in \"stream-one\" mode.",
                ));
            }
            // This is a complete StreamConfig, not an overlay on the upload
            // or an object containing another "streamSettings". Keep Build
            // permissive like infra/conf; the dialer validates the endpoint.
            Some(
                decode::<Box<Stream>>(&raw)
                    .and_then(|stream| stream.build(platform, env, depth + 1))
                    .context("Failed to build \"downloadSettings\".")?,
            )
        } else {
            None
        };
        Ok(Config {
            host: self.host,
            path: self.path,
            mode,
            headers,
            xmux,
            download_settings,
            x_padding_bytes: Some(range(self.x_padding_bytes)),
            x_padding_obfs_mode: self.x_padding_obfs_mode,
            x_padding_key: with_default(&self.x_padding_key, "x_padding"),
            x_padding_header: with_default(&self.x_padding_header, "X-Padding"),
            x_padding_placement,
            x_padding_method,
            uplink_http_method,
            session_id_placement,
            session_id_key,
            session_id_table: self.session_id_table,
            session_id_length: Some(range(self.session_id_length)),
            seq_placement,
            seq_key,
            uplink_data_placement,
            uplink_data_key,
            uplink_chunk_size: Some(range(self.uplink_chunk_size)),
            no_grpc_header: self.no_grpc_header,
            no_sse_header: self.no_sse_header,
            sc_max_each_post_bytes: Some(range(self.sc_max_each_post_bytes)),
            sc_min_posts_interval_ms: Some(range(self.sc_min_posts_interval_ms)),
            sc_max_buffered_posts: self.sc_max_buffered_posts,
            sc_stream_up_server_secs: Some(range(self.sc_stream_up_server_secs)),
            server_max_header_bytes: self.server_max_header_bytes,
            h2_params: self
                .h2_params
                .map(|p| p.to_string().into_bytes())
                .unwrap_or_default(),
        })
    }
}

fn session_table(table: &str, length: Range) -> Result<&str> {
    let table = match table {
        "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Alphabet" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "BASE36" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Base62" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "HEX" => "0123456789ABCDEF",
        "alphabet" => "abcdefghijklmnopqrstuvwxyz",
        "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
        "hex" => "0123456789abcdef",
        "number" => "0123456789",
        other => other,
    };
    let (from, to) = length.bounds();
    if from <= 0 {
        return Err(invalid("sessionIDLength.from must be greater than 0"));
    }
    if !table.is_ascii() {
        return Err(invalid("sessionIDTable must contain only ASCII characters"));
    }
    // Go sums table_size^k across the range and compares with 2^31.
    // For at least two characters the largest term suffices after k=31.
    let size = table.len() as u64;
    if size < 2
        || (to < 31
            && (from..=to).fold(0u64, |sum, k| {
                sum.saturating_add(size.saturating_pow(k as u32))
            }) < 1 << 31)
    {
        return Err(invalid("sessionIDTable or sessionIDLength is too small"));
    }
    Ok(table)
}
