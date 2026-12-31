use std::{io::ErrorKind, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use xrustcore_proto::xray::transport::internet::{reality, tls};
use xrustcore_util::{PlatformEnv, base64, platform::executable_dir};

use super::{
    Context, Result,
    common::{Strings, hex, infer_destination, with_default},
    invalid, removed,
    socket::Socket,
};

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Tls {
    pub(super) allow_insecure: bool,
    certificates: Option<Vec<Certificate>>,
    pub(super) server_name: String,
    alpn: Option<Strings>,
    pub(super) enable_session_resumption: bool,
    disable_system_root: bool,
    min_version: String,
    max_version: String,
    cipher_suites: String,
    pub(super) fingerprint: String,
    reject_unknown_sni: bool,
    curve_preferences: Option<Strings>,
    pub(super) master_key_log: String,
    pub(super) pinned_peer_cert_sha256: String,
    pub(super) verify_peer_cert_by_name: String,
    pub(super) ech_server_keys: String,
    pub(super) ech_config_list: String,
    ech_sockopt: Option<Socket>,
    #[serde(rename = "useSystemCA")]
    use_system_ca: bool,
}

fn fingerprint(name: &str) -> Result<String> {
    let name = name.to_ascii_lowercase();
    if matches!(
        name.as_str(),
        "" | "chrome"
            | "yandex"
            | "firefox"
            | "safari"
            | "ios"
            | "android"
            | "edge"
            | "360"
            | "qq"
            | "random"
            | "randomized"
            | "randomizednoalpn"
            | "unsafe"
            | "hellogolang"
            | "hellorandomized"
            | "hellorandomizedalpn"
            | "hellorandomizednoalpn"
            | "helloandroid_11_okhttp"
    ) || matches!(
        name.split_once('_'),
        Some((
            "hellofirefox",
            "auto" | "55" | "56" | "63" | "65" | "99" | "102" | "105" | "120" | "148"
        )) | Some((
            "hellochrome",
            "auto"
                | "58"
                | "62"
                | "70"
                | "72"
                | "83"
                | "87"
                | "96"
                | "100"
                | "102"
                | "106_shuffle"
                | "120"
                | "131"
                | "133"
                | "155"
                | "100_psk"
                | "112_psk_shuf"
                | "114_padding_psk_shuf"
                | "115_pq"
                | "115_pq_psk"
                | "120_pq"
        )) | Some(("helloios", "auto" | "11_1" | "12_1" | "13" | "14"))
            | Some(("helloedge", "auto" | "85" | "106"))
            | Some(("hellosafari", "auto" | "16_0" | "26_3"))
            | Some(("hello360", "auto" | "7_5" | "11_0"))
            | Some(("helloqq", "auto" | "11_1"))
    ) {
        Ok(name)
    } else {
        Err(invalid(format!("unknown \"fingerprint\": {name}")))
    }
}

impl Tls {
    pub(super) fn alpn(&self) -> &[String] {
        self.alpn.as_ref().map_or(&[], |list| &list.0)
    }

    pub(super) fn only(&self, version: &str) -> bool {
        self.min_version == version && self.max_version == version
    }

    pub(super) fn build(&self, net: &str, platform: &PlatformEnv) -> Result<tls::Config> {
        let certificate = self
            .certificates
            .iter()
            .flatten()
            .map(|c| c.build(platform))
            .collect::<Result<_>>()?;
        let next_protocol = self.alpn();
        if next_protocol.len() > 1
            && next_protocol
                .iter()
                .any(|s| s.eq_ignore_ascii_case("fromMitm"))
        {
            return Err(invalid(
                "only one element is allowed in \"alpn\" when using \"fromMitm\" in it",
            ));
        }
        let mut fingerprint = fingerprint(&self.fingerprint)?;
        if self.only("1.2") {
            if !self.ech_config_list.is_empty() {
                return Err(invalid("ECH requires TLS 1.3"));
            }
            if !(net == "chimera" && fingerprint == "yandex" && next_protocol == ["h2"]) {
                // This is the Go enum spelling for the standard TLS backend.
                fingerprint = "unsafe".into();
            }
        }
        if self.allow_insecure {
            return Err(removed(
                "\"allowInsecure\"",
                "\"pinnedPeerCertSha256\"(pcs) and \"verifyPeerCertByName\"(vcn)",
            ));
        }
        let mut pinned_peer_cert_sha256 = Vec::new();
        for hash in self
            .pinned_peer_cert_sha256
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let bytes = hex(&hash.replace(':', ""))?;
            if bytes.len() != 32 {
                return Err(invalid(format!(
                    "incorrect pinnedPeerCertSha256 length: {hash}"
                )));
            }
            pinned_peer_cert_sha256.push(bytes);
        }
        let verify_peer_cert_by_name = self
            .verify_peer_cert_by_name
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        Ok(tls::Config {
            certificate,
            server_name: self.server_name.clone(),
            next_protocol: next_protocol.to_vec(),
            enable_session_resumption: self.enable_session_resumption,
            disable_system_root: self.disable_system_root,
            min_version: self.min_version.clone(),
            max_version: self.max_version.clone(),
            cipher_suites: self.cipher_suites.clone(),
            fingerprint,
            reject_unknown_sni: self.reject_unknown_sni,
            master_key_log: self.master_key_log.clone(),
            curve_preferences: self
                .curve_preferences
                .as_ref()
                .map(|s| s.0.clone())
                .unwrap_or_default(),
            verify_peer_cert_by_name,
            pinned_peer_cert_sha256,
            use_system_ca: self.use_system_ca,
            ech_server_keys: base64::STANDARD
                .decode(&self.ech_server_keys)
                .context("invalid ECH Config")?,
            ech_config_list: self.ech_config_list.clone(),
            ech_socket_settings: self
                .ech_sockopt
                .as_ref()
                .map(Socket::build)
                .transpose()
                .context("Failed to build ech sockopt.")?,
        })
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct Certificate {
    certificate_file: String,
    certificate: Option<Vec<String>>,
    key_file: String,
    key: Option<Vec<String>>,
    usage: String,
    ocsp_stapling: u64,
    one_time_loading: bool,
    build_chain: bool,
}

impl Certificate {
    fn build(&self, platform: &PlatformEnv) -> Result<tls::Certificate> {
        use tls::certificate::Usage;
        let read = |file: &str, lines: &Option<Vec<String>>| {
            if !file.is_empty() {
                let path = platform.cert_path(&executable_dir(), Path::new(file));
                use xrustcore_util::input::{TLS_MATERIAL_LIMIT, read_limited_file};
                return read_limited_file(&path, TLS_MATERIAL_LIMIT).map_err(|error| {
                    let reason = match error.kind() {
                        ErrorKind::NotFound => "no such file or directory".into(),
                        ErrorKind::PermissionDenied => "permission denied".into(),
                        ErrorKind::IsADirectory => "is a directory".into(),
                        _ => error.to_string(),
                    };
                    super::super::ConfigError::Schema(format!("open {}: {reason}", path.display()))
                });
            }
            let contents = lines
                .as_ref()
                .filter(|l| !l.is_empty())
                .ok_or_else(|| invalid("both file and bytes are empty."))?;
            Ok(contents.join("\n").into_bytes())
        };
        let certificate = read(&self.certificate_file, &self.certificate)
            .context("failed to parse certificate")?;
        let key = if !self.key_file.is_empty() || self.key.as_ref().is_some_and(|s| !s.is_empty()) {
            read(&self.key_file, &self.key).context("failed to parse key")?
        } else {
            Vec::new()
        };
        let usage = match self.usage.to_ascii_lowercase().as_str() {
            "verify" => Usage::AuthorityVerify,
            "issue" => Usage::AuthorityIssue,
            _ => Usage::Encipherment,
        };
        Ok(tls::Certificate {
            certificate,
            key,
            usage: usage.into(),
            certificate_path: self.certificate_file.clone(),
            key_path: self.key_file.clone(),
            one_time_loading: self.one_time_loading
                || (self.key_file.is_empty() && self.certificate_file.is_empty()),
            ocsp_stapling: self.ocsp_stapling,
            build_chain: self.build_chain,
        })
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Reality {
    master_key_log: String,
    show: bool,
    target: Option<Value>,
    dest: Option<Value>,
    r#type: String,
    xver: u64,
    server_names: Option<Vec<String>>,
    private_key: String,
    min_client_ver: String,
    max_client_ver: String,
    max_time_diff: u64,
    short_ids: Option<Vec<String>>,
    mldsa65_seed: String,
    limit_fallback_upload: Limit,
    limit_fallback_download: Limit,
    fingerprint: String,
    server_name: String,
    password: String,
    public_key: String,
    short_id: String,
    mldsa65_verify: String,
    spider_x: String,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "PascalCase")]
struct Limit {
    after_bytes: u64,
    bytes_per_sec: u64,
    burst_bytes_per_sec: u64,
}

impl Limit {
    fn build(self) -> reality::LimitFallback {
        reality::LimitFallback {
            after_bytes: self.after_bytes,
            bytes_per_sec: self.bytes_per_sec,
            burst_bytes_per_sec: self.burst_bytes_per_sec,
        }
    }
}

impl Reality {
    pub(super) fn build(self) -> Result<reality::Config> {
        fn key(text: &str, name: &str, len: usize) -> Result<Vec<u8>> {
            if text.is_empty() {
                return Err(invalid(format!("empty \"{name}\"")));
            }
            base64::URL_SAFE_NO_PAD
                .decode(text)
                .ok()
                .filter(|v| v.len() == len)
                .ok_or_else(|| invalid(format!("invalid \"{name}\"")))
        }
        fn short_id(v: &str) -> Result<Vec<u8>> {
            if v.len() > 16 {
                return Err(invalid("too long \"shortId\""));
            }
            let mut id = hex(v)?;
            id.resize(8, 0);
            Ok(id)
        }
        fn version(v: &str, field: &str) -> Result<Vec<u8>> {
            if v.is_empty() {
                return Ok(vec![]);
            }
            let mut parts = vec![0; 3];
            for (i, s) in v.split('.').enumerate() {
                let Some(part) = parts.get_mut(i) else {
                    return Err(invalid(format!("invalid \"{field}\": {v}")));
                };
                *part = s
                    .parse::<u8>()
                    .ok()
                    .filter(|_| s.bytes().all(|b| b.is_ascii_digit()))
                    .ok_or_else(|| invalid(format!("\"{field}[{i}]\" should be less than 256")))?;
            }
            Ok(parts)
        }
        let mut cfg = reality::Config {
            show: self.show,
            master_key_log: self.master_key_log,
            ..Default::default()
        };
        if let Some(target) = self.target.or(self.dest) {
            let mut dest = match target {
                Value::Number(n) if n.as_u64().is_some_and(|p| p <= 65535) => n.to_string(),
                Value::String(s) => s,
                _ => return Err(invalid("invalid REALITY target")),
            };
            cfg.r#type = if !self.r#type.is_empty() {
                self.r#type
            } else {
                infer_destination(&mut dest)?
                    .ok_or_else(|| invalid("please fill in a valid value for \"target\""))?
                    .into()
            };
            cfg.dest = dest;
            cfg.xver = self.xver;
            if self.xver > 2 {
                return Err(invalid("invalid PROXY protocol version"));
            }
            cfg.server_names = self.server_names.unwrap_or_default();
            if cfg.server_names.is_empty() {
                return Err(invalid("empty \"serverNames\""));
            }
            cfg.private_key = key(&self.private_key, "privateKey", 32)?;
            cfg.min_client_ver = version(&self.min_client_ver, "minClientVer")?;
            cfg.max_client_ver = version(&self.max_client_ver, "maxClientVer")?;
            cfg.max_time_diff = self.max_time_diff;
            cfg.short_ids = self
                .short_ids
                .unwrap_or_default()
                .iter()
                .map(|s| short_id(s))
                .collect::<Result<_>>()?;
            if cfg.short_ids.is_empty() {
                return Err(invalid("empty \"shortIds\""));
            }
            if !self.mldsa65_seed.is_empty() {
                if self.mldsa65_seed == self.private_key {
                    return Err(invalid("mldsa65Seed and privateKey cannot be equal"));
                }
                cfg.mldsa65_seed = key(&self.mldsa65_seed, "mldsa65Seed", 32)?;
            }
            cfg.limit_fallback_upload = Some(self.limit_fallback_upload.build());
            cfg.limit_fallback_download = Some(self.limit_fallback_download.build());
        } else {
            cfg.fingerprint = fingerprint(&self.fingerprint)?;
            if matches!(cfg.fingerprint.as_str(), "unsafe" | "hellogolang") {
                return Err(invalid("invalid REALITY fingerprint"));
            }
            if self.server_names.is_some_and(|v| !v.is_empty()) {
                return Err(invalid(
                    r#"non-empty "serverNames", please use "serverName" instead"#,
                ));
            }
            cfg.server_name = self.server_name;
            cfg.public_key = key(
                &with_default(&self.password, &self.public_key),
                "password",
                32,
            )?;
            if self.short_ids.is_some_and(|v| !v.is_empty()) {
                return Err(invalid(
                    r#"non-empty "shortIds", please use "shortId" instead"#,
                ));
            }
            cfg.short_id = short_id(&self.short_id)?;
            if !self.mldsa65_verify.is_empty() {
                cfg.mldsa65_verify = key(&self.mldsa65_verify, "mldsa65Verify", 1952)?;
            }
            cfg.spider_x = with_default(&self.spider_x, "/");
            if !cfg.spider_x.starts_with('/') {
                return Err(invalid("invalid \"spiderX\""));
            }
            let (path, ranges) =
                super::methods::take_query(cfg.spider_x, ["p", "c", "t", "i", "r"]);
            cfg.spider_x = path;
            for value in ranges {
                let mut parts = value.split('-');
                let min = parts.next().unwrap_or_default();
                let max = parts.next().unwrap_or(min);
                cfg.spider_y
                    .extend([min, max].map(|s| s.parse::<i64>().unwrap_or_default()));
            }
        }
        Ok(cfg)
    }
}
