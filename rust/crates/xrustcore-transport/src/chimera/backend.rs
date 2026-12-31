//! One immutable destination, trust policy and ticket budget. Never keep
//! the caller's cancellation token or a strong reference to its profile.

use std::{
    io,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use x509_parser::parse_x509_certificate;
use xrustcore_core::async_trait;
use xrustcore_net::{DialOptions, Port};
use xrustcore_session::CancellationToken;
use xrustcore_tls::browser::{Client, ClientStream, Session};
use xrustcore_util::fill_random;
use xrustcore_utls::{ClientHelloParams, ClientHelloSpec, ClientKeys, build_with_ticket};

use super::{
    ClientPlan, Handshake, HttpClient, Purpose, VerifiedDial,
    route12::Offer,
    session::{ResumeError, SessionCache, TicketPool},
};
use crate::{
    AsyncStream, BoxStream, DialContext, MemoryStreamConfig, StreamAddr, TransportError,
    http_common::take_xff,
    raw,
    tls::{self, TlsInfo, TlsVersion},
};

type Socket = ClientStream<BoxStream>;

impl AsyncStream for Socket {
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
            cipher_suite: None,
        })
    }
}

pub struct TlsDial {
    raw: DialContext,
    client: Client,
    sessions: Option<SessionCache<Session>>,
    tickets: Option<TicketPool<Session>>,
}

impl HttpClient<TlsDial> {
    /// Prepare a dedicated client, e.g. for the two fresh Route12 probes.
    /// Normal stream dials use the registry's profile-local pool.
    pub async fn prepare(ctx: &DialContext) -> Result<Self, TransportError> {
        let plan = ClientPlan::new(&ctx.stream_config, &ctx.destination)?;
        let settings = ctx
            .stream_config
            .security_settings
            .as_ref()
            .ok_or(TransportError::InvalidConfig(
                "chimera requires TLS security",
            ))?
            .unpack()?;
        let name = plan.verify_name.clone();
        let client =
            tokio::task::spawn_blocking(move || tls::browser_client(settings, &name)).await??;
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
            ..ctx.clone()
        };
        let dial = TlsDial {
            raw,
            client,
            sessions: SessionCache::new(&plan),
            tickets: plan.config.route12.as_ref().and_then(TicketPool::new),
        };
        Ok(Self::new(plan, dial))
    }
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
            ctx.destination.port = Port::new(port);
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
    ) -> io::Result<(Handshake<Socket>, Option<Session>)> {
        let (raw, keys) = plan.hello(session.map_or(&[][..], Session::ticket), bootstrap)?;
        let (socket, next) = self
            .client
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
    ) -> Result<Handshake<Socket>, ResumeError> {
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
        if let Some(pool) = &self.tickets {
            return self
                .resumed(plan, purpose, pool)
                .await
                .map_err(io::Error::other);
        }
        let raw = self.tcp(plan, purpose, None).await?;
        let session = self
            .sessions
            .as_ref()
            .and_then(|s| s.get(plan.sni()))
            .filter(|s| !s.expired());
        let (result, ticket) = self.handshake(plan, raw, session.as_deref(), false).await?;
        if let Some(cache) = &self.sessions
            && (ticket.is_some() || !result.socket.negotiated().resumed)
        {
            cache.put(plan.sni().to_owned(), ticket);
        }
        Ok(result)
    }

    fn export(&self, socket: &Socket, label: &[u8], context: &[u8]) -> io::Result<[u8; 26]> {
        let mut out = [0; 26];
        socket.negotiated().export(label, context, &mut out)?;
        Ok(out)
    }
}
