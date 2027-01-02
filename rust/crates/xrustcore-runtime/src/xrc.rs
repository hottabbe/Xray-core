//! Transport guards for the XRustCore v1 VLESS capability marker.
//!
//! The marker is carried as an unknown VLESS `Addons` protobuf field inside an
//! already protected VLESS stream. It must never change the transport's
//! handshake, record boundaries, masking, or HTTP/framing contract. This
//! module deliberately recognizes only a narrow set of paths where the VLESS
//! header is ordinary application bytes and FinalMask cannot rewrite it:
//!
//! * canonical `raw` TCP with outer TLS/REALITY or VLESS Encryption, without
//!   custom RAW header/proxy-protocol framing;
//! * `chimera` with outer TLS (including TLS 1.2 stream-one/Route12 paths);
//! * FinalMask TCP is either empty, IP filters only, or a single
//!   `fragment` plan restricted to the first TLS hello (`packets 0..=1`).
//!
//! Everything else (XHTTP, plaintext/unprotected Chimera, Vision, reverse,
//! fallback, arbitrary FinalMask transforms, browser dialer, unknown
//! wrappers) stays on the legacy wire path. The Chimera marker is carried
//! inside the VLESS header within the existing HTTP/2 POST body; it never
//! edits HTTP headers, HPACK, SETTINGS, or a ClientHello.

use xrustcore_proto::{Name, xray::transport::internet::finalmask as proto};
use xrustcore_transport::{FinalMask, MemoryStreamConfig, SecurityType, TransportSettings};

/// Returns whether this transport path is allowed to negotiate XRustCore v1.
///
/// `has_vless_encryption` is true when the VLESS Encryption layer is
/// configured on this endpoint. Callers decide separately whether the
/// connection is a Mux carrier or another command; this guard only checks the
/// transport's ability to carry the extra VLESS Addons bytes without touching
/// its own protocol.
pub(crate) fn transport_allows_v1(stream: &MemoryStreamConfig, has_vless_encryption: bool) -> bool {
    if stream.protocol_name == "chimera" {
        return stream.security_type == SecurityType::Tls
            && !stream
                .sockopt
                .as_ref()
                .is_some_and(|socket| socket.accept_proxy_protocol)
            && finalmask_allows_v1(&stream.finalmask);
    }
    if stream.protocol_name != "raw" {
        return false;
    }
    let protected = matches!(
        stream.security_type,
        SecurityType::Tls | SecurityType::Reality
    ) || has_vless_encryption;
    if !protected || stream.security_type == SecurityType::Ech {
        return false;
    }
    if let Some(TransportSettings::Raw(raw)) = &stream.transport_settings {
        if raw.header_settings.is_some() || raw.accept_proxy_protocol {
            return false;
        }
    } else if stream.transport_settings.is_some() {
        return false;
    }
    if stream
        .sockopt
        .as_ref()
        .is_some_and(|socket| socket.accept_proxy_protocol)
    {
        return false;
    }
    finalmask_allows_v1(&stream.finalmask)
}

fn finalmask_allows_v1(mask: &FinalMask) -> bool {
    let mut fragment_seen = false;
    for message in &mask.tcp {
        if message.r#type == proto::filter::Config::full_name() {
            // FinalMask filter only accepts/rejects peers; it does not alter
            // the stream bytes.
            continue;
        }
        if message.r#type == proto::fragment::Config::full_name() {
            if fragment_seen {
                return false;
            }
            let Ok(config) = message.unpack::<proto::fragment::Config>() else {
                return false;
            };
            // Only Go's "tlshello" plan (packets_from == 0, packets_to == 1)
            // is allowed. It consumes the first TLS handshake record and
            // joins the stream afterwards, leaving the VLESS header bytes
            // untouched. Other fragment plans can split/merge application
            // writes and therefore must keep the legacy wire format.
            if config.packets_from != 0 || config.packets_to != 1 {
                return false;
            }
            fragment_seen = true;
            continue;
        }
        if message.r#type.is_empty() {
            return false;
        }
        // Unknown or stream-transforming masks (noise, custom headers,
        // sudoku, xmc, proxy protocol, etc.) are not safe for a new field.
        let _ = &message.value;
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrustcore_proto::{
        TypedMessage,
        xray::transport::internet::{
            StreamConfig,
            finalmask::{fragment::Config as FragmentConfig, noise::Config as NoiseConfig},
            headers::noop::ConnectionConfig,
            raw,
        },
    };
    use xrustcore_transport::MemoryStreamConfig;

    fn stream(protocol: &str, security: &str) -> MemoryStreamConfig {
        MemoryStreamConfig {
            protocol_name: protocol.into(),
            security_type: security.parse().unwrap(),
            ..MemoryStreamConfig::default()
        }
    }

    #[test]
    fn protected_raw_paths_allow_v1() {
        assert!(transport_allows_v1(&stream("raw", "tls"), false));
        assert!(transport_allows_v1(&stream("raw", "reality"), false));
        assert!(transport_allows_v1(&stream("raw", "none"), true));
        assert!(transport_allows_v1(&stream("chimera", "tls"), false));
    }

    #[test]
    fn plaintext_or_unrelated_protocols_stay_legacy() {
        assert!(!transport_allows_v1(&stream("raw", "none"), false));
        assert!(!transport_allows_v1(&stream("raw", "ech"), true));
        assert!(!transport_allows_v1(&stream("chimera", "none"), true));
        assert!(!transport_allows_v1(&stream("chimera", "reality"), false));
        for protocol in ["xhttp", "ws", "grpc", "mkcp", "hysteria", "xdrive"] {
            assert!(!transport_allows_v1(&stream(protocol, "tls"), true));
        }
    }

    #[test]
    fn custom_raw_framing_stays_legacy() {
        let mut config = stream("raw", "tls");
        config.transport_settings = Some(TransportSettings::Raw(raw::Config {
            accept_proxy_protocol: true,
            ..Default::default()
        }));
        assert!(!transport_allows_v1(&config, false));

        let mut config = stream("raw", "tls");
        config.transport_settings = Some(TransportSettings::Raw(raw::Config {
            header_settings: Some(TypedMessage::pack(&ConnectionConfig::default())),
            ..Default::default()
        }));
        assert!(!transport_allows_v1(&config, false));
    }

    #[test]
    fn hello_only_fragment_and_filters_preserve_v1() {
        let mut config = stream("raw", "reality");
        config.finalmask.tcp = vec![
            TypedMessage::pack(&FragmentConfig {
                packets_from: 0,
                packets_to: 1,
                ..Default::default()
            }),
            TypedMessage::pack(&proto::filter::Config::default()),
        ];
        assert!(transport_allows_v1(&config, false));
    }

    #[test]
    fn application_fragment_and_other_masks_stay_legacy() {
        for (from, to) in [(0, 0), (0, 2), (1, 1), (2, 4)] {
            let mut config = stream("raw", "tls");
            config.finalmask.tcp = vec![TypedMessage::pack(&FragmentConfig {
                packets_from: from,
                packets_to: to,
                ..Default::default()
            })];
            assert!(!transport_allows_v1(&config, false), "{from}..={to}");
        }

        let mut config = stream("raw", "tls");
        config.finalmask.tcp = vec![TypedMessage::pack(&NoiseConfig::default())];
        assert!(!transport_allows_v1(&config, false));

        let mut config = stream("raw", "tls");
        config.finalmask.tcp = vec![
            TypedMessage::pack(&FragmentConfig {
                packets_from: 0,
                packets_to: 1,
                ..Default::default()
            }),
            TypedMessage::pack(&FragmentConfig {
                packets_from: 0,
                packets_to: 1,
                ..Default::default()
            }),
        ];
        assert!(!transport_allows_v1(&config, false));
    }

    #[test]
    fn chimera_requires_tls_safe_masks_and_no_proxy_protocol() {
        let mut config = stream("chimera", "tls");
        config.finalmask.tcp = vec![TypedMessage::pack(&FragmentConfig {
            packets_from: 0,
            packets_to: 1,
            ..Default::default()
        })];
        assert!(transport_allows_v1(&config, false));

        config.finalmask.tcp = vec![TypedMessage::pack(&FragmentConfig {
            packets_from: 1,
            packets_to: 2,
            ..Default::default()
        })];
        assert!(!transport_allows_v1(&config, false));

        let mut config = stream("chimera", "tls");
        config.sockopt = Some(xrustcore_proto::xray::transport::internet::SocketConfig {
            accept_proxy_protocol: true,
            ..Default::default()
        });
        assert!(!transport_allows_v1(&config, false));
    }

    #[test]
    fn empty_finalmask_is_safe() {
        let config = stream("raw", "tls");
        assert!(config.finalmask.tcp.is_empty());
        assert!(transport_allows_v1(&config, false));
    }

    #[test]
    fn raw_config_conversion_keeps_protocol_name() {
        let proto_config = StreamConfig {
            protocol_name: "tcp".into(),
            security_type: "tls".into(),
            ..Default::default()
        };
        let config = MemoryStreamConfig::try_from(proto_config).unwrap();
        assert_eq!(config.protocol_name, "raw");
        assert!(transport_allows_v1(&config, false));
    }
}
