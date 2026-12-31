mod chimera;
mod http_header;
mod masks;
mod masque_warp;
mod methods;
mod security;
mod socket;
mod xhttp;

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use xrustcore_proto::{
    Name,
    xray::transport::internet::{StreamConfig, TransportConfig},
};
use xrustcore_util::PlatformEnv;

use super::{Context, Result, TypedMessage, common, invalid, removed};

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Stream {
    #[serde(deserialize_with = "common::address_field")]
    address: Option<String>,
    port: u16,
    method: Option<String>,
    network: Option<String>,
    security: String,
    tls_settings: Option<security::Tls>,
    reality_settings: Option<security::Reality>,
    raw_settings: Option<methods::Raw>,
    tcp_settings: Option<methods::Raw>,
    xhttp_settings: Option<Box<xhttp::Xhttp>>,
    splithttp_settings: Option<Box<xhttp::Xhttp>>,
    chimera_settings: Option<chimera::Chimera>,
    kcp_settings: Option<methods::Kcp>,
    grpc_settings: Option<methods::Grpc>,
    ws_settings: Option<methods::WebSocket>,
    httpupgrade_settings: Option<methods::HttpUpgrade>,
    hysteria_settings: Option<methods::Hysteria>,
    masque_settings: Option<methods::Masque>,
    xdrive_settings: Option<methods::Xdrive>,
    sockopt: Option<socket::Socket>,
    finalmask: Option<socket::FinalMask>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_masks: Option<Vec<socket::Mask>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_masks: Option<Vec<socket::Mask>>,
}

fn network(name: &str) -> Result<&'static str> {
    Ok(match name.to_ascii_lowercase().as_str() {
        "tcp" | "raw" => "raw",
        "xhttp" | "splithttp" => "xhttp",
        "chimera" => "chimera",
        "kcp" | "mkcp" => "mkcp",
        "grpc" => "grpc",
        "ws" | "websocket" => "websocket",
        "httpupgrade" => "httpupgrade",
        "hysteria" => "hysteria",
        "masque" => "masque",
        "xdrive" => "xdrive",
        "h2" | "h3" | "http" => {
            return Err(removed(
                "HTTP transport (without header padding, etc.)",
                "XHTTP stream-one H2 & H3",
            ));
        }
        "quic" => {
            return Err(removed(
                "QUIC transport (without web service, etc.)",
                "XHTTP stream-one H3",
            ));
        }
        _ => {
            return Err(invalid(format!(
                "Config: unknown transport protocol: {name}"
            )));
        }
    })
}

fn transport(name: &str, message: impl Name) -> TransportConfig {
    TransportConfig {
        protocol_name: name.into(),
        settings: Some(TypedMessage::pack(&message)),
    }
}

pub(super) fn check_depth(depth: usize) -> Result<()> {
    if depth > 8 {
        return Err(invalid("too many nested downloadSettings"));
    }
    Ok(())
}

impl Stream {
    pub(super) fn build(
        mut self,
        platform: &PlatformEnv,
        env: &mut HashMap<String, String>,
        depth: usize,
    ) -> Result<StreamConfig> {
        check_depth(depth)?;
        if self.tcp_masks.is_some() || self.udp_masks.is_some() {
            self.finalmask.get_or_insert_with(Default::default).extend(
                self.tcp_masks.take().unwrap_or_default(),
                self.udp_masks.take().unwrap_or_default(),
            );
        }
        let name = network(self.method.or(self.network).as_deref().unwrap_or("raw"))?;
        let mut stream = StreamConfig {
            protocol_name: name.into(),
            port: self.port.into(),
            address: self.address.as_deref().map(common::address),
            ..Default::default()
        };
        let tls = self.tls_settings.unwrap_or_default();
        let security = self.security.to_ascii_lowercase();
        let secure = match security.as_str() {
            "" | "none" => None,
            "tls" => {
                if name == "xhttp" && tls.only("1.2") && tls.alpn() == ["h3"] {
                    return Err(invalid("XHTTP over HTTP/3 requires TLS 1.3"));
                }
                Some(TypedMessage::pack(
                    &tls.build(name, platform)
                        .context("Failed to build TLS config.")?,
                ))
            }
            "reality" => {
                // In addition to Xray's RAW, XHTTP and gRPC, XRustCore can
                // run its two HTTP/1.1 upgrades over the same secured TCP.
                if !matches!(name, "raw" | "xhttp" | "grpc" | "websocket" | "httpupgrade") {
                    return Err(invalid(
                        "REALITY requires RAW, XHTTP, gRPC, WebSocket or HTTPUpgrade",
                    ));
                }
                let reality = self
                    .reality_settings
                    .ok_or_else(|| invalid("REALITY: Empty \"realitySettings\"."))?;
                Some(TypedMessage::pack(
                    &reality.build().context("Failed to build REALITY config.")?,
                ))
            }
            "xtls" => {
                return Err(removed(
                    "Legacy XTLS",
                    "xtls-rprx-vision with TLS or REALITY",
                ));
            }
            _ => return Err(invalid(format!("Unknown security \"{}\".", self.security))),
        };
        if let Some(msg) = secure {
            stream.security_type.clone_from(&msg.r#type);
            stream.security_settings.push(msg);
        }
        // Settings are independent of the selected network; never invent an
        // entry just because the user specified a transport name.
        let transports = &mut stream.transport_settings;
        if let Some(raw) = self.raw_settings.or(self.tcp_settings) {
            transports.push(transport(
                "raw",
                raw.build().context("Failed to build RAW config.")?,
            ));
        }
        if let Some(http) = self.xhttp_settings.or(self.splithttp_settings) {
            transports.push(transport(
                "xhttp",
                http.build(platform, env, depth)
                    .context("Failed to build XHTTP config.")?,
            ));
        }
        if let Some(chimera) = self.chimera_settings {
            if name != "chimera" {
                return Err(invalid(
                    "\"chimeraSettings\" requires \"network\": \"chimera\"",
                ));
            }
            chimera.validate_tls(&security, &tls)?;
            transports.push(transport(
                "chimera",
                chimera
                    .build()
                    .context("Failed to build Chimera config.")
                    .context("Failed to build Chimera config.")?,
            ));
        }
        if let Some(kcp) = self.kcp_settings {
            transports.push(transport(
                "mkcp",
                kcp.build().context("Failed to build mKCP config.")?,
            ));
        }
        if let Some(grpc) = self.grpc_settings {
            transports.push(transport("grpc", grpc.build()));
        }
        if let Some(ws) = self.ws_settings {
            transports.push(transport("websocket", ws.build()));
        }
        if let Some(upgrade) = self.httpupgrade_settings {
            transports.push(transport(
                "httpupgrade",
                upgrade
                    .build()
                    .context("Failed to build HTTPUpgrade config.")?,
            ));
        }
        if let Some(hy) = self.hysteria_settings {
            transports.push(transport(
                "hysteria",
                hy.build().context("Failed to build Hysteria config.")?,
            ));
        }
        if let Some(masque) = self.masque_settings {
            transports.push(transport(
                "masque",
                masque.build().context("Failed to build MASQUE config.")?,
            ));
        }
        let xdrive_h3 = security == "tls" && name == "xdrive" && tls.alpn() == ["h3"];
        if let Some(xdrive) = self.xdrive_settings {
            let cfg = xdrive
                .build(xdrive_h3)
                .context("Failed to build XDRIVE config.")?;
            if xdrive_h3
                && cfg.service == "google-drive"
                && self
                    .finalmask
                    .as_ref()
                    .is_some_and(socket::FinalMask::has_non_noise_udp)
            {
                return Err(invalid(
                    "XDRIVE: over h3 to Google Drive the only supported UDP mask is noise",
                ));
            }
            transports.push(transport("xdrive", cfg));
        }
        stream.socket_settings = self
            .sockopt
            .map(|s| s.build())
            .transpose()
            .context("Failed to build sockopt.")?;
        if let Some(masks) = self.finalmask {
            masks.apply(&mut stream, platform, env)?;
        }
        if xdrive_h3
            && stream
                .quic_params
                .as_ref()
                .is_some_and(|q| matches!(q.congestion.as_str(), "brutal" | "force-brutal"))
        {
            return Err(invalid("XDRIVE: over h3 congestion must be bbr or reno"));
        }
        Ok(stream)
    }
}
