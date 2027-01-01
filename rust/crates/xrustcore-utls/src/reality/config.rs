use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{ClientHelloSpec, Error, Result, hello::sni, keys::dh};

/// Decoded protobuf values. `short_id` is right-padded with zeroes by the
/// schema builder. Spider, logging and fallback fields are for the I/O driver.
pub struct RealityClientConfig {
    pub show: bool,
    pub fingerprint: String,
    pub server_name: String,
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub mldsa65_verify: Option<Vec<u8>>,
    pub spider_x: String,
    pub spider_y: [i64; 10],
    pub master_key_log: String,
}

impl RealityClientConfig {
    pub fn new(server_name: String, public_key: [u8; 32], short_id: [u8; 8]) -> Self {
        Self {
            show: false,
            fingerprint: String::new(),
            server_name,
            public_key,
            short_id,
            mldsa65_verify: None,
            spider_x: "/".into(),
            spider_y: [0; 10],
            master_key_log: String::new(),
        }
    }

    pub fn spec(&self) -> Result<ClientHelloSpec> {
        let mut spec = ClientHelloSpec::from_fingerprint(&self.fingerprint)?;
        // A raw HelloRandomized ID gets a fresh seed per connection. Only
        // TLS 1.3 draws can carry REALITY authentication.
        if let ClientHelloSpec::Randomized { tls13, .. } = &mut spec {
            *tls13 = true;
        }
        if !spec.supports_reality() {
            return Err(Error::Config(
                "REALITY client requires TLS 1.3 with X25519 or X25519MLKEM768",
            ));
        }
        sni(&self.server_name)?;
        if self
            .mldsa65_verify
            .as_ref()
            .is_some_and(|pk| pk.len() != 1952)
        {
            return Err(Error::Config("ML-DSA-65 public key length"));
        }
        if !self.spider_x.starts_with('/') {
            return Err(Error::Config("spiderX must start with /"));
        }
        Ok(spec)
    }

    pub fn validate(&self) -> Result<()> {
        self.spec()?;
        // Test for a non-contributory peer before starting an actual dial.
        dh(&StaticSecret::from([1; 32]), &self.public_key)?;
        Ok(())
    }
}

#[derive(Default)]
pub struct LimitFallback {
    pub after_bytes: u64,
    pub bytes_per_sec: u64,
    pub burst_bytes_per_sec: u64,
}

pub struct RealityServerConfig {
    pub show: bool,
    pub dest: String,
    pub r#type: String,
    pub xver: u64,
    pub server_names: Vec<String>,
    pub private_key: Zeroizing<[u8; 32]>,
    pub min_client_ver: Option<[u8; 3]>,
    pub max_client_ver: Option<[u8; 3]>,
    /// Milliseconds. Zero disables timestamp freshness checking, as in Go
    /// xtls/reality. Set a positive value to reject stale handshakes.
    pub max_time_diff: u64,
    pub short_ids: Vec<[u8; 8]>,
    pub mldsa65_seed: Option<Zeroizing<[u8; 32]>>,
    pub limit_fallback_upload: LimitFallback,
    pub limit_fallback_download: LimitFallback,
    pub master_key_log: String,
}

impl RealityServerConfig {
    pub fn new(
        dest: String,
        server_names: Vec<String>,
        private_key: [u8; 32],
        short_ids: Vec<[u8; 8]>,
    ) -> Self {
        Self {
            show: false,
            dest,
            r#type: "tcp".into(),
            xver: 0,
            server_names,
            private_key: Zeroizing::new(private_key),
            min_client_ver: None,
            max_client_ver: None,
            max_time_diff: 0,
            short_ids,
            mldsa65_seed: None,
            limit_fallback_upload: LimitFallback::default(),
            limit_fallback_download: LimitFallback::default(),
            master_key_log: String::new(),
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        PublicKey::from(&StaticSecret::from(*self.private_key)).to_bytes()
    }

    pub fn validate(&self) -> Result<()> {
        if self.dest.is_empty() || self.xver > 2 {
            return Err(Error::Config("invalid REALITY target or PROXY version"));
        }
        if self.server_names.is_empty() || self.short_ids.is_empty() {
            return Err(Error::Config("empty serverNames or shortIds"));
        }
        if self
            .min_client_ver
            .zip(self.max_client_ver)
            .is_some_and(|(lo, hi)| lo > hi)
        {
            return Err(Error::Config("reversed client version range"));
        }
        if *self.private_key == [0; 32] {
            return Err(Error::Config("empty REALITY private key"));
        }
        if self.mldsa65_seed.as_ref() == Some(&self.private_key) {
            return Err(Error::Config("ML-DSA seed must differ from X25519 key"));
        }
        Ok(())
    }
}
