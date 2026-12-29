//! HTTP/1 upgrade and HTTP/2 tunnels share the same socket metadata and defaults.

use std::time::{SystemTime, UNIX_EPOCH};

use http::uri::Authority;
use xrustcore_proto::xray::transport::internet::{HappyEyeballsConfig, SocketConfig};

use crate::{
    AsyncStream, StreamAddr,
    tls::{TlsInfo, TlsVersion},
};

pub(crate) fn authority(host: &str) -> Option<Authority> {
    let value = host.parse::<Authority>().ok()?;
    (!value.host().is_empty() && !host.contains('@')).then_some(value)
}

// Consume HTTP-only sockopts before asking RAW to validate the rest.
// Build emits this default HappyEyeballsConfig even for XFF alone.
pub(crate) fn take_xff(opts: &mut SocketConfig) -> Vec<String> {
    let default = HappyEyeballsConfig {
        interleave: 1,
        max_concurrent_try: 4,
        ..Default::default()
    };
    if opts.happy_eyeballs.as_ref() == Some(&default) {
        opts.happy_eyeballs = None;
    }
    std::mem::take(&mut opts.trusted_x_forwarded_for)
}

pub(crate) fn days() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 86400
}

pub(crate) fn chrome_version(days: u64) -> usize {
    153 + (days.saturating_sub(20704 + 7) / 16) as usize
}

pub(crate) fn browser_agent(browser: &str, days: u64) -> String {
    if browser == "firefox" {
        let major = 155 + days.saturating_sub(20704) / 16;
        return format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{major}.0) Gecko/20100101 Firefox/{major}.0"
        );
    }
    let major = chrome_version(days);
    let suffix = if browser == "edge" {
        format!(" Edg/{major}.0.0.0")
    } else {
        String::new()
    };
    format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36{suffix}"
    )
}

/// Snapshot before passing the socket to a connection driver.
pub(crate) struct Metadata {
    pub(crate) peer: Option<StreamAddr>,
    pub(crate) local: Option<StreamAddr>,
    tls: Option<Negotiated>,
}

struct Negotiated {
    version: TlsVersion,
    alpn: Option<Vec<u8>>,
    server_name: Option<String>,
    resumed: bool,
}

impl Metadata {
    pub(crate) fn from_socket(socket: &dyn AsyncStream) -> Self {
        Self {
            peer: socket.peer_addr().ok().flatten(),
            local: socket.local_addr().ok().flatten(),
            tls: socket.tls_info().map(|info| Negotiated {
                version: info.version,
                alpn: info.alpn.map(<[u8]>::to_vec),
                server_name: info.server_name.map(str::to_owned),
                resumed: info.resumed,
            }),
        }
    }

    pub(crate) fn tls_info(&self) -> Option<TlsInfo<'_>> {
        let tls = self.tls.as_ref()?;
        Some(TlsInfo {
            version: tls.version,
            alpn: tls.alpn.as_deref(),
            server_name: tls.server_name.as_deref(),
            resumed: tls.resumed,
        })
    }
}
