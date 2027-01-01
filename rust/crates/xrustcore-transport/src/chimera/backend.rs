//! One immutable destination, trust policy and ticket budget. Never keep
//! the caller's cancellation token or a strong reference to its profile.

use std::{
    fs::OpenOptions,
    io,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use tokio_util::either::Either;
use x509_parser::parse_x509_certificate;
use xrustcore_core::async_trait;
use xrustcore_net::{DialDiagnostics, DialOptions, Port};
use xrustcore_proto::{TypedMessage, xray::transport::internet::tls as proto};
use xrustcore_session::CancellationToken;
use xrustcore_tls::browser::{Client, ClientStream, Session};
use xrustcore_util::fill_random;
use xrustcore_utls::{ClientHelloParams, ClientHelloSpec, ClientKeys, build_with_ticket};
use zeroize::Zeroize;

use super::{
    ClientPlan, Handshake, HttpClient, Purpose, VerifiedDial,
    config::key_logging,
    route12::Offer,
    session::{ResumeError, SessionCache, TicketPool},
};
use crate::{
    AsyncStream, BoxStream, DialContext, MemoryStreamConfig, SecurityType, StreamAddr,
    TransportError,
    http_common::take_xff,
    raw,
    tls::{self, TlsInfo, TlsVersion},
};

type BrowserSocket = ClientStream<BoxStream>;
type Socket = Either<BrowserSocket, BoxStream>;

impl AsyncStream for BrowserSocket {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.get_ref().peer_addr()
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.get_ref().local_addr()
    }

    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        let state = self.negotiated();
        Some(TlsInfo {
            version: if state.is_tls13() {
                TlsVersion::Tls13
            } else {
                TlsVersion::Tls12
            },
            alpn: state.alpn.as_deref(),
            server_name: state.server_name.as_deref(),
            resumed: state.resumed,
            cipher_suite: Some(state.cipher_suite),
        })
    }
}

impl AsyncStream for Socket {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        match self {
            Either::Left(browser) => browser.peer_addr(),
            Either::Right(tls) => tls.peer_addr(),
        }
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        match self {
            Either::Left(browser) => browser.local_addr(),
            Either::Right(tls) => tls.local_addr(),
        }
    }

    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        match self {
            Either::Left(browser) => browser.tls_info(),
            Either::Right(tls) => tls.tls_info(),
        }
    }
}

pub struct TlsDial {
    raw: DialContext,
    client: Either<Client, DialContext>,
    sessions: Option<SessionCache<Session>>,
    tickets: Option<TicketPool<Session>>,
    diagnostics: Option<DialDiagnostics>,
}

impl HttpClient<TlsDial> {
    /// Prepare a dedicated client, e.g. for the two fresh Route12 probes.
    /// Normal stream dials use the registry's profile-local pool.
    pub async fn prepare(ctx: &DialContext) -> Result<Self, TransportError> {
        let plan = ClientPlan::new(&ctx.stream_config, &ctx.destination)?;
        let mut settings: proto::Config = ctx
            .stream_config
            .security_settings
            .as_ref()
            .ok_or(TransportError::InvalidConfig(
                "chimera requires TLS security",
            ))?
            .unpack()?;
        // Xray's GetTLSConfig puts all certificate entries into the root pool.
        // Encipherment/issuing keys belong to GetCertificate (the server side),
        // not to GetClientCertificate. Never send these keys as client auth.
        for cert in &mut settings.certificate {
            cert.usage = proto::certificate::Usage::AuthorityVerify.into();
            cert.key.zeroize();
            cert.key_path.zeroize();
        }
        settings.ech_server_keys.zeroize();
        if settings.ech_config_list.is_empty() {
            settings.ech_socket_settings = None;
        }
        if key_logging(&settings) {
            let path = settings.master_key_log.clone();
            if !tokio::task::spawn_blocking(move || key_log_available(&path)).await? {
                settings.master_key_log.clear();
            } else if plan.config.route12.is_some() {
                return Err(TransportError::InvalidConfig(
                    "chimera: route12 does not allow TLS key logging",
                ));
            }
        }
        let mut sockopt = ctx.stream_config.sockopt.clone();
        if let Some(opts) = &mut sockopt {
            take_xff(opts);
        }
        let raw = DialContext {
            cancel: CancellationToken::new(),
            // The first caller's deadline must not affect future reservations.
            timeout: DialOptions::default().connect_timeout,
            stream_config: Arc::new(MemoryStreamConfig {
                sockopt,
                finalmask: ctx.stream_config.finalmask.clone(),
                ..Default::default()
            }),
            fragment_record_limit: plan
                .config
                .route12
                .as_ref()
                .map(|_| super::ROUTE12_FRAGMENT_RECORD_LIMIT),
            ..ctx.clone()
        };
        let client = if !settings.ech_config_list.is_empty() || key_logging(&settings) {
            // ECH and key logging use the shared TLS connector, which supports
            // both options and fails closed on ECH rejection. Route12 always
            // stays on its signed browser ClientHello.
            settings.server_name.clone_from(&plan.verify_name);
            settings.fingerprint.clear();
            // These preferences aren't copied into Go's uTLS config.
            settings.curve_preferences.clear();
            settings.cipher_suites.clear();
            let tls_ctx = DialContext {
                stream_config: Arc::new(MemoryStreamConfig {
                    protocol_name: "chimera".into(),
                    security_type: SecurityType::Tls,
                    security_settings: Some(TypedMessage::pack(&settings)),
                    ..Default::default()
                }),
                ..raw.clone()
            };
            Either::Right(tls_ctx)
        } else {
            let name = plan.verify_name.clone();
            Either::Left(
                tokio::task::spawn_blocking(move || tls::browser_client(settings, &name)).await??,
            )
        };
        let dial = TlsDial {
            raw,
            client,
            sessions: SessionCache::new(&plan),
            tickets: plan.config.route12.as_ref().and_then(TicketPool::new),
            diagnostics: ctx.diagnostics.clone(),
        };
        Ok(Self::new(plan, dial))
    }
}

impl TlsDial {
    fn emit(&self, stage: &str, status: &str, detail: &str) {
        if let Some(diagnostics) = &self.diagnostics {
            diagnostics.emit(stage, status, detail);
        }
    }
}

fn key_log_available(path: &str) -> bool {
    let mut options = OpenOptions::new();
    options.create(true).read(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).is_ok()
}

impl ClientPlan {
    fn sni(&self) -> &str {
        self.config
            .route12
            .as_ref()
            .map_or(&self.verify_name, |r| &r.sni)
    }

    fn hello(&self, ticket: &[u8], bootstrap: bool) -> io::Result<(Vec<u8>, Option<ClientKeys>)> {
        let route = self.config.route12.as_ref();
        let (mut raw, keys) = match route.filter(|r| r.offer != Offer::Browser) {
            Some(r) => {
                let mut random = [0; 32];
                fill_random(&mut random)?;
                let (keys, public) = if r.offer == Offer::Tunnel {
                    let (key, public) = ClientKeys::x25519().map_err(io::Error::other)?;
                    (Some(key), Some(public))
                } else {
                    (None, None)
                };
                let mut raw = r
                    .custom_hello(random, ticket, public)
                    .map_err(io::Error::other)?;
                if bootstrap {
                    fill_random(&mut raw[39..71])?;
                }
                (raw, keys)
            }
            None => {
                let spec = ClientHelloSpec::Chrome155;
                let params = ClientHelloParams::new(spec, self.sni()).map_err(io::Error::other)?;
                let raw = build_with_ticket(spec, &params, ticket).map_err(io::Error::other)?;
                (raw, Some(params.keys))
            }
        };
        if !bootstrap && let Some(route) = route {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(io::Error::other)?;
            route
                .sign_client_hello(&mut raw, now.as_secs() as i64)
                .map_err(io::Error::other)?;
        }
        Ok((raw, keys))
    }
}

impl TlsDial {
    async fn tcp(
        &self,
        plan: &ClientPlan,
        purpose: Purpose,
        bootstrap: Option<u16>,
    ) -> io::Result<BoxStream> {
        let mut ctx = self.raw.clone();
        if let Some(port) = bootstrap {
            ctx.set_dial_port(Port::new(port));
        }
        raw::dial_tuned(&ctx, ctx.stream_config.sockopt.as_ref(), |tcp| {
            if purpose == Purpose::Data && bootstrap.is_none() {
                plan.tune_stream_socket(tcp);
            }
        })
        .await
        .map_err(io::Error::other)
    }

    async fn handshake(
        &self,
        plan: &ClientPlan,
        io: BoxStream,
        session: Option<&Session>,
        bootstrap: bool,
    ) -> io::Result<(Handshake<BrowserSocket>, Option<Session>)> {
        let (raw, keys) = plan.hello(session.map_or(&[][..], Session::ticket), bootstrap)?;
        let Either::Left(client) = &self.client else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        let (socket, next) = client
            .connect(io, &raw, keys, session)
            .await
            .map_err(io::Error::from)?;
        let state = socket.negotiated();
        let (_, cert) =
            parse_x509_certificate(state.leaf_der()).map_err(|_| io::ErrorKind::InvalidData)?;
        let leaf_spki = cert.public_key().raw.to_vec();
        let tls = socket.tls_info().ok_or(io::ErrorKind::PermissionDenied)?;
        let extended_master_secret = state.extended_master_secret;
        // Check before publishing any ticket, including bootstrap state.
        plan.verify_tls(tls, extended_master_secret, &leaf_spki, bootstrap)?;
        Ok((
            Handshake {
                socket,
                extended_master_secret,
                leaf_spki,
            },
            next,
        ))
    }

    async fn resumed(
        &self,
        plan: &ClientPlan,
        purpose: Purpose,
        pool: &TicketPool<Session>,
    ) -> Result<Handshake<BrowserSocket>, ResumeError> {
        let port = plan
            .config
            .route12
            .as_ref()
            .and_then(|r| r.bootstrap_port)
            .ok_or(ResumeError::Bootstrap)?;
        pool.connect(
            || async {
                let raw = self
                    .tcp(plan, purpose, Some(port))
                    .await
                    .map_err(|_| ResumeError::Dial)?;
                // No HTTP, greeting, bearer or application bytes on bootstrap.
                let (_, ticket) = self
                    .handshake(plan, raw, None, true)
                    .await
                    .map_err(|_| ResumeError::Bootstrap)?;
                ticket.ok_or(ResumeError::NoSession)
            },
            || async {
                self.tcp(plan, purpose, None)
                    .await
                    .map_err(|_| ResumeError::Dial)
            },
            |raw, session| async move {
                if session.expired() {
                    return Err(ResumeError::NoSession);
                }
                let (conn, next) = self
                    .handshake(plan, raw, Some(&session), false)
                    .await
                    .map_err(|e| {
                        if e.kind() == io::ErrorKind::UnexpectedEof {
                            ResumeError::Eof
                        } else {
                            ResumeError::Authentication
                        }
                    })?;
                Ok((conn, next.filter(|t| t.ticket() != session.ticket())))
            },
        )
        .await
    }
}

#[async_trait]
impl VerifiedDial for TlsDial {
    type Socket = Socket;

    async fn connect(&self, plan: &ClientPlan, purpose: Purpose) -> io::Result<Handshake<Socket>> {
        let route = plan.config.route12.as_ref();
        let stage = if route.is_some() { "route12" } else { "tls" };
        if self.diagnostics.is_some() {
            let detail = format!(
                "mode={:?} route12={} route12_direct={:?} route12_offer={:?} resumption={}",
                plan.config.mode,
                route.is_some(),
                route.map(|r| r.direct),
                route.map(|r| r.offer),
                plan.resumption(),
            );
            self.emit(stage, "start", &detail);
        }
        let result = async {
            if let Either::Right(ctx) = &self.client {
                let client = tls::Client::prepare(ctx).await.map_err(io::Error::other)?;
                let raw = self.tcp(plan, purpose, None).await?;
                let socket = client.connect(raw).await.map_err(io::Error::other)?;
                return Ok(Handshake {
                    socket: Either::Right(socket),
                    // EMS and leaf SPKI are checked by Route12 only.
                    extended_master_secret: false,
                    leaf_spki: Vec::new(),
                });
            }
            let result = if let Some(pool) = &self.tickets {
                self.resumed(plan, purpose, pool)
                    .await
                    .map_err(io::Error::other)?
            } else {
                let raw = self.tcp(plan, purpose, None).await?;
                let mut offer = self
                    .sessions
                    .as_ref()
                    .and_then(|cache| cache.offer(plan.sni()))
                    .filter(|offer| !offer.session.expired());
                let session = offer.as_ref().map(|offer| offer.session.as_ref());
                let (result, ticket) = self
                    .handshake(plan, raw, session, false)
                    .await
                    .inspect_err(|error| {
                        tracing::debug!(
                            ?purpose,
                            ticket = session.is_some(),
                            kind = ?error.kind(),
                            "Chimera TLS handshake failed"
                        );
                    })?;
                if let Some(offer) = &mut offer {
                    offer.resumed = result.socket.negotiated().resumed;
                }
                if let (Some(cache), Some(ticket)) = (&self.sessions, ticket) {
                    cache.put(plan.sni().to_owned(), Some(ticket));
                }
                result
            };
            Ok(Handshake {
                socket: Either::Left(result.socket),
                extended_master_secret: result.extended_master_secret,
                leaf_spki: result.leaf_spki,
            })
        }
        .await;
        match &result {
            Ok(_) => self.emit(stage, "ok", ""),
            Err(error) => self.emit(stage, "failed", &format!("error={error}")),
        }
        result
    }

    fn export(&self, socket: &Socket, label: &[u8], context: &[u8]) -> io::Result<[u8; 26]> {
        let Either::Left(socket) = socket else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        let mut out = [0; 26];
        socket.negotiated().export(label, context, &mut out)?;
        Ok(out)
    }
}
