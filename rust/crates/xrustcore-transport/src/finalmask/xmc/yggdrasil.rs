//! Minecraft Yggdrasil authentication for the XMC finalmask.
//!
//! The client authenticates and joins the session with the server's
//! encryption-request key; the server verifies the resulting login through the
//! session server's `hasJoined` endpoint. The signed `textures` property in
//! Login Finished is verified with the API's `signaturePublickey`.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};

use bytes::Bytes;
use http::{Method, Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rsa::{Pkcs1v15Sign, PublicKey, pkcs8::DecodePublicKey};
use serde::{Deserialize, Serialize};
use tokio::{
    task::JoinHandle,
    time::{Instant, sleep, timeout, timeout_at},
};
use xrustcore_net::{Address, Destination, Network, Port, dial_tcp};
use xrustcore_proto::{TypedMessage, xray::transport::internet::tls};
use xrustcore_session::CancellationToken;
use xrustcore_util::{Uuid, base64};

use super::{InvalidMask, TransportError, XmcConfig};
use crate::{BoxStream, DialContext, MemoryStreamConfig, SecurityType, tls as tls_transport};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_BODY_SIZE: usize = 1 << 20;
const JOIN_ATTEMPTS: usize = 2;
const VERIFY_TIMEOUT: Duration = Duration::from_secs(10);
const VERIFY_FIRST_POLL: Duration = Duration::from_millis(10);
const VERIFY_MAX_POLL: Duration = Duration::from_millis(200);

/// SHA-1 DigestInfo prefix from RFC 8017 section 9.2.
const SHA1_PREFIX: &[u8] = &[
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
];

#[derive(Clone, Debug, PartialEq, Eq)]
struct ApiError {
    status: u16,
    code: String,
    message: String,
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.message.is_empty() {
            f.write_str(&self.code)
        } else {
            write!(f, "{}: {}", self.code, self.message)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ErrorKind {
    Api(ApiError),
    Other,
    NotJoined,
    ProfileMismatch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Error {
    message: String,
    kind: ErrorKind,
}

impl Error {
    fn other(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: ErrorKind::Other,
        }
    }

    fn api(status: u16, code: String, message: String) -> Self {
        let api = ApiError {
            status,
            code,
            message,
        };
        Self {
            message: api.to_string(),
            kind: ErrorKind::Api(api),
        }
    }

    fn not_joined(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: ErrorKind::NotJoined,
        }
    }

    fn profile_mismatch(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: ErrorKind::ProfileMismatch,
        }
    }

    fn context(self, context: &str) -> Self {
        Self {
            message: format!("{context}: {}", self.message),
            kind: self.kind,
        }
    }

    fn is_forbidden(&self) -> bool {
        matches!(
            &self.kind,
            ErrorKind::Api(api)
                if api.status == 403 || api.code == "ForbiddenOperationException"
        )
    }

    pub(super) fn is_verification_rejection(&self) -> bool {
        matches!(self.kind, ErrorKind::NotJoined | ErrorKind::ProfileMismatch)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Profile {
    #[serde(default)]
    pub(super) id: String,
    #[serde(default)]
    pub(super) name: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(super) struct Property {
    #[serde(default)]
    pub(super) name: String,
    #[serde(default)]
    pub(super) value: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(super) signature: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct AccountProfile {
    #[serde(default)]
    pub(super) id: String,
    #[serde(default)]
    pub(super) name: String,
    #[serde(default)]
    pub(super) properties: Vec<Property>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Agent {
    name: String,
    version: i32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct AuthenticateRequest {
    agent: Agent,
    username: String,
    password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    client_token: String,
    #[serde(default, skip_serializing_if = "is_false")]
    request_user: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
struct AuthenticateResponse {
    access_token: String,
    client_token: String,
    available_profiles: Vec<Profile>,
    selected_profile: Option<Profile>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct RefreshRequest {
    access_token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    client_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    selected_profile: Option<Profile>,
    #[serde(default, skip_serializing_if = "is_false")]
    request_user: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
struct RefreshResponse {
    access_token: String,
    client_token: String,
    selected_profile: Option<Profile>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct JoinRequest {
    access_token: String,
    selected_profile: String,
    server_id: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct ErrorDocument {
    #[serde(default)]
    error: String,
    #[serde(default, rename = "errorMessage")]
    error_message: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct Metadata {
    #[serde(default, rename = "signaturePublickey")]
    signature_public_key: String,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// A parsed Yggdrasil API root and the account fields used by the client.
pub(super) struct Config {
    scheme: String,
    authority: String,
    base_path: String,
    username: String,
    password: String,
    player: String,
}

impl Config {
    pub(super) fn from_proto(
        config: &xrustcore_proto::xray::transport::internet::finalmask::xmc::Yggdrasil,
    ) -> Result<Self, Error> {
        Self::new(
            &config.api,
            &config.username,
            &config.password,
            &config.player,
        )
    }

    fn new(api: &str, username: &str, password: &str, player: &str) -> Result<Self, Error> {
        let trimmed = api.trim();
        let uri: Uri = trimmed
            .parse()
            .map_err(|e| Error::other(format!("invalid yggdrasil api: {e}")))?;
        let scheme = uri
            .scheme_str()
            .ok_or_else(|| Error::other("invalid yggdrasil api scheme: \"\""))?;
        if scheme != "http" && scheme != "https" {
            return Err(Error::other(format!(
                "invalid yggdrasil api scheme: {scheme:?}"
            )));
        }
        let authority = uri
            .authority()
            .ok_or_else(|| Error::other("invalid yggdrasil api: missing host"))?;
        if authority.host().is_empty() {
            return Err(Error::other("invalid yggdrasil api: missing host"));
        }
        if uri.query().is_some_and(|query| !query.is_empty()) || trimmed.contains('#') {
            return Err(Error::other(
                "invalid yggdrasil api: query and fragment are not allowed",
            ));
        }
        let path = uri.path();
        let base_path = path.strip_suffix('/').unwrap_or(path);
        Ok(Self {
            scheme: scheme.to_owned(),
            authority: authority.as_str().to_owned(),
            base_path: base_path.to_owned(),
            username: username.to_owned(),
            password: password.to_owned(),
            player: player.to_owned(),
        })
    }

    fn base_url_string(&self) -> String {
        format!("{}://{}{}", self.scheme, self.authority, self.base_path)
    }

    fn endpoint(&self, parts: &[&str]) -> String {
        format!(
            "{}://{}{}/{}",
            self.scheme,
            self.authority,
            self.base_path,
            parts.join("/")
        )
    }

    async fn authenticate(
        &self,
        client: &HttpClient,
        client_token: &str,
    ) -> Result<AuthenticateResponse, Error> {
        let request = AuthenticateRequest {
            agent: Agent {
                name: "Minecraft".into(),
                version: 1,
            },
            username: self.username.clone(),
            password: self.password.clone(),
            client_token: client_token.to_owned(),
            request_user: false,
        };
        let body = encode_request(&request)?;
        let response: Option<AuthenticateResponse> = client
            .json(
                Method::POST,
                &self.endpoint(&["authserver", "authenticate"]),
                Some(body),
            )
            .await
            .map_err(|e| e.context("yggdrasil authenticate"))?;
        let response = response.unwrap_or_default();
        if response.access_token.is_empty() {
            return Err(Error::other("empty access token").context("yggdrasil authenticate"));
        }
        Ok(response)
    }

    async fn refresh(
        &self,
        client: &HttpClient,
        access_token: &str,
        client_token: &str,
        profile: &Profile,
    ) -> Result<RefreshResponse, Error> {
        let request = RefreshRequest {
            access_token: access_token.to_owned(),
            client_token: client_token.to_owned(),
            selected_profile: Some(profile.clone()),
            request_user: false,
        };
        let body = encode_request(&request)?;
        let response: Option<RefreshResponse> = client
            .json(
                Method::POST,
                &self.endpoint(&["authserver", "refresh"]),
                Some(body),
            )
            .await
            .map_err(|e| e.context("yggdrasil refresh"))?;
        let response = response.unwrap_or_default();
        if response.access_token.is_empty() {
            return Err(Error::other("empty access token").context("yggdrasil refresh"));
        }
        Ok(response)
    }

    async fn join(
        &self,
        client: &HttpClient,
        access_token: &str,
        profile: &Profile,
        server_id: &str,
    ) -> Result<(), Error> {
        let request = JoinRequest {
            access_token: access_token.to_owned(),
            selected_profile: profile.id.replace('-', ""),
            server_id: server_id.to_owned(),
        };
        let body = encode_request(&request)?;
        client
            .send_json(
                Method::POST,
                &self.endpoint(&["sessionserver", "session", "minecraft", "join"]),
                Some(body),
            )
            .await
            .map_err(|e| e.context("yggdrasil join"))?;
        Ok(())
    }

    async fn has_joined(
        &self,
        client: &HttpClient,
        username: &str,
        server_id: &str,
    ) -> Result<Option<AccountProfile>, Error> {
        let query = format!(
            "serverId={}&username={}",
            query_escape(server_id),
            query_escape(username)
        );
        let endpoint = format!(
            "{}?{query}",
            self.endpoint(&["sessionserver", "session", "minecraft", "hasJoined"])
        );
        let profile: Option<AccountProfile> = client
            .json::<AccountProfile>(Method::GET, &endpoint, None)
            .await
            .map_err(|e| e.context("yggdrasil hasJoined"))?;
        let profile = profile.unwrap_or_default();
        if profile.id.is_empty() && profile.name.is_empty() {
            return Ok(None);
        }
        Ok(Some(profile))
    }

    async fn metadata(&self, client: &HttpClient) -> Result<Metadata, Error> {
        let base = self.base_url_string();
        let mut endpoints = vec![base];
        if !self.base_path.is_empty() && !self.base_path.ends_with('/') {
            endpoints.push(format!(
                "{}://{}{}/",
                self.scheme, self.authority, self.base_path
            ));
        }
        let mut last_error = None;
        for endpoint in endpoints {
            match client.json::<Metadata>(Method::GET, &endpoint, None).await {
                Ok(metadata) => return Ok(metadata.unwrap_or_default()),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error
            .unwrap_or_else(|| Error::other("no metadata endpoint"))
            .context("yggdrasil metadata"))
    }

    fn select_profile(&self, response: &AuthenticateResponse) -> Result<Profile, Error> {
        if !self.player.is_empty() {
            for available in &response.available_profiles {
                if available.name == self.player {
                    return Ok(available.clone());
                }
            }
            for available in &response.available_profiles {
                if available.name.eq_ignore_ascii_case(&self.player) {
                    return Ok(available.clone());
                }
            }
            return Err(Error::other(format!(
                "yggdrasil profile {:?} is not available for this account",
                self.player
            )));
        }
        if let Some(selected) = &response.selected_profile {
            return Ok(selected.clone());
        }
        match response.available_profiles.len() {
            0 => Err(Error::other("yggdrasil account has no available profiles")),
            1 => Ok(response.available_profiles[0].clone()),
            _ => {
                let names: Vec<&str> = response
                    .available_profiles
                    .iter()
                    .map(|profile| profile.name.as_str())
                    .collect();
                Err(Error::other(format!(
                    "yggdrasil account has multiple profiles ({}), set \"player\" to choose one",
                    names.join(", ")
                )))
            }
        }
    }
}

fn encode_request<T: Serialize>(request: &T) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(request).map_err(|e| Error::other(format!("encode yggdrasil request: {e}")))
}

const QUERY_ESCAPE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

fn query_escape(value: &str) -> String {
    utf8_percent_encode(value, QUERY_ESCAPE)
        .to_string()
        .replace("%20", "+")
}

struct Driver(JoinHandle<()>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct HttpClient {
    plain: Arc<MemoryStreamConfig>,
    secure: Arc<MemoryStreamConfig>,
}

impl HttpClient {
    fn new() -> Self {
        let secure = MemoryStreamConfig {
            security_type: SecurityType::Tls,
            security_settings: Some(TypedMessage::pack(&tls::Config::default())),
            ..MemoryStreamConfig::default()
        };
        Self {
            plain: Arc::new(MemoryStreamConfig::default()),
            secure: Arc::new(secure),
        }
    }

    async fn json<T: for<'de> Deserialize<'de>>(
        &self,
        method: Method,
        endpoint: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Option<T>, Error> {
        let content = self.send_json(method, endpoint, body).await?;
        if content.iter().all(u8::is_ascii_whitespace) {
            return Ok(None);
        }
        serde_json::from_slice(&content)
            .map(Some)
            .map_err(|e| Error::other(format!("decode yggdrasil response: {e}")))
    }

    async fn send_json(
        &self,
        method: Method,
        endpoint: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, Error> {
        let (status, content) = self.send(method, endpoint, body).await?;
        if !(200..300).contains(&status.as_u16()) {
            let document = if content.is_empty() {
                ErrorDocument::default()
            } else {
                serde_json::from_slice(&content).unwrap_or_default()
            };
            let code = if document.error.is_empty() {
                status_line(status)
            } else {
                document.error
            };
            return Err(Error::api(status.as_u16(), code, document.error_message));
        }
        Ok(content)
    }

    async fn send(
        &self,
        method: Method,
        endpoint: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(StatusCode, Vec<u8>), Error> {
        timeout(REQUEST_TIMEOUT, self.send_inner(method, endpoint, body))
            .await
            .map_err(|_| Error::other("yggdrasil request: context deadline exceeded"))?
    }

    async fn send_inner(
        &self,
        method: Method,
        endpoint: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(StatusCode, Vec<u8>), Error> {
        let uri: Uri = endpoint
            .parse()
            .map_err(|e| Error::other(format!("create yggdrasil request: {e}")))?;
        let secure = match uri.scheme_str() {
            Some("http") => false,
            Some("https") => true,
            _ => return Err(Error::other("invalid yggdrasil endpoint scheme")),
        };
        let authority = uri
            .authority()
            .ok_or_else(|| Error::other("yggdrasil endpoint has no host"))?;
        let host = authority.host();
        let host = host
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .unwrap_or(host);
        let address = Address::parse_host(host)
            .map_err(|e| Error::other(format!("invalid yggdrasil endpoint host: {e}")))?;
        let port = authority
            .port_u16()
            .unwrap_or(if secure { 443 } else { 80 });
        let destination = Destination::new(Network::Tcp, address, Port::new(port))
            .map_err(|e| Error::other(format!("invalid yggdrasil endpoint: {e}")))?;
        let memory = if secure {
            self.secure.clone()
        } else {
            self.plain.clone()
        };
        let ctx = DialContext::new(destination, memory, CancellationToken::new());
        let socket = dial_tcp(&ctx.destination, REQUEST_TIMEOUT)
            .await
            .map_err(|e| Error::other(format!("yggdrasil request: {e}")))?;
        let mut stream: BoxStream = Box::new(socket);
        if secure {
            stream = tls_transport::Client::prepare(&ctx)
                .await
                .map_err(|e| Error::other(format!("yggdrasil request: {e}")))?
                .connect_alpn(stream, b"http/1.1")
                .await
                .map_err(|e| Error::other(format!("yggdrasil request: {e}")))?;
        }
        let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| Error::other(format!("yggdrasil request: {e}")))?;
        let _driver = Driver(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let target = uri
            .path_and_query()
            .map(|value| value.as_str())
            .unwrap_or("/");
        let target = if target.is_empty() { "/" } else { target };
        let host_header = authority
            .as_str()
            .rsplit('@')
            .next()
            .unwrap_or(authority.as_str());
        let mut builder = Request::builder()
            .method(method)
            .uri(target)
            .header(header::HOST, host_header)
            .header(header::ACCEPT, "application/json");
        if body.is_some() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        let request = builder
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|e| Error::other(format!("create yggdrasil request: {e}")))?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|e| Error::other(format!("yggdrasil request: {e}")))?;
        let status = response.status();
        let mut body = response.into_body();
        let mut content = Vec::new();
        while content.len() < MAX_BODY_SIZE {
            let Some(frame) = body.frame().await else {
                break;
            };
            let frame = frame.map_err(|e| Error::other(format!("read yggdrasil response: {e}")))?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            let remaining = MAX_BODY_SIZE - content.len();
            let take = remaining.min(data.len());
            content.extend_from_slice(&data[..take]);
            if take < data.len() {
                break;
            }
        }
        Ok((status, content))
    }
}

fn status_line(status: StatusCode) -> String {
    match status.canonical_reason() {
        Some(reason) => format!("{} {reason}", status.as_u16()),
        None => status.as_u16().to_string(),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Token {
    pub(super) access_token: String,
    pub(super) client_token: String,
    pub(super) profile: Profile,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct LoginProperty {
    pub(super) name: String,
    pub(super) value: String,
    pub(super) signature: String,
    pub(super) signed: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct LoginProfile {
    pub(super) username: String,
    pub(super) uuid: [u8; 16],
    pub(super) properties: Vec<LoginProperty>,
}

impl LoginProfile {
    pub(super) fn textures(&self) -> Option<&LoginProperty> {
        self.properties
            .iter()
            .find(|property| property.name == "textures")
    }
}

pub(super) fn property_list_from_yggdrasil(properties: Vec<Property>) -> Vec<LoginProperty> {
    properties
        .into_iter()
        .map(|property| LoginProperty {
            name: property.name,
            value: property.value,
            signed: !property.signature.is_empty(),
            signature: property.signature,
        })
        .collect()
}

/// The client-side login state. Tokens are cached for the lifetime of the
/// process and shared by all connections using the same account.
pub(super) struct Auth {
    config: Arc<Config>,
    client: HttpClient,
    token: tokio::sync::Mutex<Token>,
    key: tokio::sync::Mutex<Option<Arc<PublicKey>>>,
    login_mu: Arc<tokio::sync::Mutex<()>>,
}

impl Auth {
    pub(super) async fn lock_login(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.login_mu.clone().lock_owned().await
    }

    pub(super) async fn login(&self) -> Result<Token, Error> {
        let mut token = self.token.lock().await;
        self.login_locked(&mut token).await
    }

    async fn login_locked(&self, state: &mut Token) -> Result<Token, Error> {
        if !state.access_token.is_empty() && !state.profile.id.is_empty() {
            return Ok(state.clone());
        }
        let response = self
            .config
            .authenticate(&self.client, &state.client_token)
            .await?;
        let profile = self.config.select_profile(&response)?;
        normalize_minecraft_uuid(&profile.id)?;

        let mut token = Token {
            access_token: response.access_token,
            client_token: response.client_token,
            profile,
        };
        if token.client_token.is_empty() {
            token.client_token = state.client_token.clone();
        }
        let selected_matches = response
            .selected_profile
            .as_ref()
            .is_some_and(|selected| same_yggdrasil_id(&selected.id, &token.profile.id));
        if !selected_matches {
            let refreshed = self
                .config
                .refresh(
                    &self.client,
                    &token.access_token,
                    &token.client_token,
                    &token.profile,
                )
                .await?;
            token.access_token = refreshed.access_token;
            if !refreshed.client_token.is_empty() {
                token.client_token = refreshed.client_token;
            }
            if let Some(profile) = refreshed.selected_profile {
                token.profile = profile;
            }
        }
        *state = token.clone();
        Ok(token)
    }

    /// Performs the standard Minecraft session join. A forbidden response means
    /// the cached token was revoked, so the client logs in again once.
    pub(super) async fn join(&self, server_id: &str) -> Result<Token, Error> {
        let mut state = self.token.lock().await;
        let mut last_error = None;
        for _ in 0..JOIN_ATTEMPTS {
            let token = self.login_locked(&mut state).await?;
            match self
                .config
                .join(&self.client, &token.access_token, &token.profile, server_id)
                .await
            {
                Ok(()) => return Ok(token),
                Err(error) => {
                    let forbidden = error.is_forbidden();
                    last_error = Some(error);
                    if !forbidden {
                        break;
                    }
                    *state = Token::default();
                }
            }
        }
        Err(last_error.unwrap_or_else(|| Error::other("yggdrasil join failed")))
    }

    /// Validates the signed textures property returned in Login Finished, like
    /// a vanilla Minecraft client does.
    pub(super) async fn verify_login_profile(&self, profile: &LoginProfile) -> Result<(), Error> {
        let textures = profile
            .textures()
            .ok_or_else(|| Error::other("login success has no textures property"))?;
        if !textures.signed || textures.signature.is_empty() {
            return Err(Error::other("textures property is not signed"));
        }

        let first = self.signature_public_key().await;
        if let Ok(key) = &first
            && verify_yggdrasil_property(key, &textures.value, &textures.signature).is_ok()
        {
            return Ok(());
        }

        // The API may have rotated its key pair, so fetch it again and retry once.
        match self.refresh_signature_public_key().await {
            Ok(key) => verify_yggdrasil_property(&key, &textures.value, &textures.signature)
                .map_err(|e| e.context("invalid textures signature")),
            Err(refresh_error) => match first {
                Ok(_) => Err(refresh_error.context("refresh texture signature key")),
                Err(fetch_error) => Err(fetch_error.context("fetch texture signature key")),
            },
        }
    }

    async fn signature_public_key(&self) -> Result<Arc<PublicKey>, Error> {
        let mut cached = self.key.lock().await;
        if let Some(key) = &*cached {
            return Ok(key.clone());
        }
        let key = Arc::new(self.fetch_signature_public_key().await?);
        *cached = Some(key.clone());
        Ok(key)
    }

    async fn refresh_signature_public_key(&self) -> Result<Arc<PublicKey>, Error> {
        let mut cached = self.key.lock().await;
        let key = Arc::new(self.fetch_signature_public_key().await?);
        *cached = Some(key.clone());
        Ok(key)
    }

    async fn fetch_signature_public_key(&self) -> Result<PublicKey, Error> {
        let metadata = timeout(REQUEST_TIMEOUT, self.config.metadata(&self.client))
            .await
            .map_err(|_| Error::other("yggdrasil metadata: context deadline exceeded"))??;
        parse_yggdrasil_public_key(&metadata.signature_public_key)
    }
}

/// The server-side `hasJoined` verifier for one API root.
pub(super) struct Verifier {
    config: Arc<Config>,
    client: HttpClient,
}

impl Verifier {
    async fn has_joined(
        &self,
        username: &str,
        server_id: &str,
    ) -> Result<Option<AccountProfile>, Error> {
        self.config
            .has_joined(&self.client, username, server_id)
            .await
    }
}

static AUTH_CACHE: LazyLock<Mutex<HashMap<String, Arc<Auth>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static VERIFIER_CACHE: LazyLock<Mutex<HashMap<String, Arc<Verifier>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(HEX[usize::from(byte >> 4)] as char);
        output.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    output
}

pub(super) fn auth_for(config: Arc<Config>) -> Result<Arc<Auth>, Error> {
    if config.username.is_empty() || config.password.is_empty() {
        return Err(Error::other(
            "yggdrasil username and password are required on client",
        ));
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, config.password.as_bytes());
    let key = format!(
        "{}\0{}\0{}\0{}",
        config.base_url_string(),
        config.username,
        hex_lower(digest.as_ref()),
        config.player
    );
    let mut cache = AUTH_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(auth) = cache.get(&key) {
        return Ok(auth.clone());
    }
    let auth = Arc::new(Auth {
        config,
        client: HttpClient::new(),
        token: tokio::sync::Mutex::new(Token::default()),
        key: tokio::sync::Mutex::new(None),
        login_mu: Arc::new(tokio::sync::Mutex::new(())),
    });
    cache.insert(key, auth.clone());
    Ok(auth)
}

pub(super) fn verifier_for(api: &str) -> Result<Arc<Verifier>, Error> {
    let config = Config::new(api, "", "", "")?;
    Ok(verifier_for_config(Arc::new(config)))
}

fn verifier_for_config(config: Arc<Config>) -> Arc<Verifier> {
    let key = config.base_url_string();
    let mut cache = VERIFIER_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(verifier) = cache.get(&key) {
        return verifier.clone();
    }
    let verifier = Arc::new(Verifier {
        config,
        client: HttpClient::new(),
    });
    cache.insert(key, verifier.clone());
    verifier
}

pub(super) fn allow_from_config(
    entries: &[xrustcore_proto::xray::transport::internet::finalmask::xmc::YggdrasilAllow],
) -> Result<HashMap<[u8; 16], String>, Error> {
    let mut allow = HashMap::with_capacity(entries.len());
    for entry in entries {
        if entry.uuid.len() != 16 {
            return Err(Error::other(format!(
                "bad allow list UUID length: {}",
                entry.uuid.len()
            )));
        }
        let mut id = [0_u8; 16];
        id.copy_from_slice(&entry.uuid);
        allow.entry(id).or_insert_with(|| entry.name.clone());
    }
    Ok(allow)
}

pub(super) fn normalize_minecraft_uuid(value: &str) -> Result<[u8; 16], Error> {
    let mut nibbles = Vec::with_capacity(value.len());
    for byte in value.bytes() {
        if byte == b'-' {
            continue;
        }
        let nibble = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => {
                return Err(Error::other(format!(
                    "invalid minecraft UUID {value:?}: invalid byte"
                )));
            }
        };
        nibbles.push(nibble);
    }
    if nibbles.len() % 2 != 0 {
        return Err(Error::other(format!(
            "invalid minecraft UUID {value:?}: odd length hex string"
        )));
    }
    if nibbles.len() != 32 {
        return Err(Error::other(format!(
            "invalid minecraft UUID {value:?}: bad length {}",
            nibbles.len() / 2
        )));
    }
    let mut id = [0_u8; 16];
    for (index, pair) in nibbles.as_chunks::<2>().0.iter().enumerate() {
        id[index] = (pair[0] << 4) | pair[1];
    }
    Ok(id)
}

pub(super) fn same_yggdrasil_id(a: &str, b: &str) -> bool {
    let a: Vec<u8> = a
        .bytes()
        .filter(|&byte| byte != b'-')
        .map(|byte| byte.to_ascii_lowercase())
        .collect();
    let b: Vec<u8> = b
        .bytes()
        .filter(|&byte| byte != b'-')
        .map(|byte| byte.to_ascii_lowercase())
        .collect();
    a == b
}

pub(super) fn format_minecraft_uuid(id: [u8; 16]) -> String {
    Uuid::from_bytes(id).to_string()
}

/// Computes the Minecraft session hash: SHA-1 of the server id, shared secret
/// and public key rendered like Java's `BigInteger#toString(16)`.
pub(super) fn minecraft_server_id(
    server_id: &[u8],
    shared_secret: &[u8],
    public_key: &[u8],
) -> String {
    let mut context = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    context.update(server_id);
    context.update(shared_secret);
    context.update(public_key);
    let digest = context.finish();
    let mut digest = digest.as_ref().to_vec();

    let negative = digest[0] & 0x80 != 0;
    if negative {
        let mut carry = true;
        for byte in digest.iter_mut().rev() {
            *byte = !*byte;
            if carry {
                *byte = byte.wrapping_add(1);
                carry = *byte == 0;
            }
        }
    }
    let mut rendered = hex_lower(&digest);
    let trimmed = rendered.trim_start_matches('0').to_owned();
    rendered = if trimmed.is_empty() {
        "0".to_owned()
    } else {
        trimmed
    };
    if negative {
        format!("-{rendered}")
    } else {
        rendered
    }
}

fn decode_base64_signature(signature: &str) -> Result<Vec<u8>, Error> {
    base64::STANDARD
        .decode(signature)
        .or_else(|_| base64::STANDARD_NO_PAD.decode(signature))
        .map_err(|e| Error::other(format!("decode property signature: {e}")))
}

fn parse_pem(value: &str) -> Option<Vec<u8>> {
    let begin = value.find("-----BEGIN ")?;
    let after_begin = &value[begin..];
    let line_end = after_begin.find('\n')?;
    let rest = &after_begin[line_end + 1..];
    let end = rest.find("-----END ")?;
    let body: String = rest[..end]
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    base64::STANDARD.decode(&body).ok()
}

fn parse_yggdrasil_public_key(value: &str) -> Result<PublicKey, Error> {
    let value = value.trim();
    if value.is_empty() {
        return Err(Error::other(
            "yggdrasil api does not expose signaturePublickey",
        ));
    }
    let der = if let Some(der) = parse_pem(value) {
        der
    } else {
        let compact: String = value.chars().filter(|c| !c.is_whitespace()).collect();
        base64::STANDARD
            .decode(&compact)
            .map_err(|e| Error::other(format!("decode signaturePublickey: {e}")))?
    };
    PublicKey::from_public_key_der(&der)
        .map_err(|e| Error::other(format!("parse signaturePublickey: {e}")))
}

fn verify_yggdrasil_property(key: &PublicKey, value: &str, signature: &str) -> Result<(), Error> {
    let raw = decode_base64_signature(signature)?;
    let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, value.as_bytes());
    let scheme = Pkcs1v15Sign {
        hash_len: Some(digest.as_ref().len()),
        prefix: SHA1_PREFIX.to_vec().into_boxed_slice(),
    };
    key.verify(scheme, digest.as_ref(), &raw)
        .map_err(|e| Error::other(format!("verify property signature: {e}")))
}

/// Polls `hasJoined` until the player joins or the verification window ends.
pub(super) async fn verify_login(
    verifier: &Verifier,
    username: &str,
    uuid: [u8; 16],
    server_id: &str,
) -> Result<LoginProfile, Error> {
    let deadline = Instant::now() + VERIFY_TIMEOUT;
    let mut poll = VERIFY_FIRST_POLL;
    loop {
        let account = match timeout_at(deadline, verifier.has_joined(username, server_id)).await {
            Ok(result) => result?,
            Err(_) => {
                return Err(Error::other(
                    "yggdrasil hasJoined: context deadline exceeded",
                ));
            }
        };
        if let Some(account) = account {
            let profile_uuid = normalize_minecraft_uuid(&account.id)?;
            if profile_uuid != uuid {
                return Err(Error::profile_mismatch(
                    "yggdrasil profile does not match the login: uuid",
                ));
            }
            if account.name != username {
                return Err(Error::profile_mismatch(
                    "yggdrasil profile does not match the login: name",
                ));
            }
            return Ok(LoginProfile {
                username: account.name,
                uuid: profile_uuid,
                properties: property_list_from_yggdrasil(account.properties),
            });
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::not_joined(format!(
                "player did not join the minecraft session: {username:?}"
            )));
        }
        sleep(poll.min(remaining)).await;
        if Instant::now() >= deadline {
            return Err(Error::not_joined(format!(
                "player did not join the minecraft session: {username:?}"
            )));
        }
        if poll < VERIFY_MAX_POLL {
            poll = (poll * 2).min(VERIFY_MAX_POLL);
        }
    }
}

pub(super) struct PlanYggdrasil {
    pub(super) config: Option<Arc<Config>>,
    pub(super) verifier: Option<Arc<Verifier>>,
    pub(super) allow: HashMap<[u8; 16], String>,
}

pub(super) fn plan_yggdrasil(config: &XmcConfig) -> Result<PlanYggdrasil, TransportError> {
    let Some(yggdrasil) = &config.yggdrasil else {
        return Ok(PlanYggdrasil {
            config: None,
            verifier: None,
            allow: HashMap::new(),
        });
    };
    let parsed = Arc::new(
        Config::from_proto(yggdrasil)
            .map_err(|_| InvalidMask("invalid XMC Yggdrasil configuration"))?,
    );
    let allow = allow_from_config(&yggdrasil.allow)
        .map_err(|_| InvalidMask("invalid XMC Yggdrasil allow list"))?;
    let verifier = verifier_for(&parsed.base_url_string())
        .map_err(|_| InvalidMask("invalid XMC Yggdrasil configuration"))?;
    Ok(PlanYggdrasil {
        config: Some(parsed),
        verifier: Some(verifier),
        allow,
    })
}

#[cfg(test)]
mod tests {
    use std::{
        convert::Infallible,
        future::Future,
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use http::{HeaderValue, Response};
    use hyper::{
        Request, body::Incoming, server::conn::http1 as server_http1, service::service_fn,
    };
    use rsa::{PrivateKey, pkcs1::EncodeRsaPrivateKey, pkcs8::EncodePublicKey};
    use serde_json::json;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::sleep,
    };
    use xrustcore_proto::xray::transport::internet::finalmask::xmc;

    use super::*;
    use crate::finalmask::xmc::Plan;

    type ApiFuture = Pin<Box<dyn Future<Output = Response<Full<Bytes>>> + Send>>;
    type ApiHandler = Arc<dyn Fn(Request<Incoming>) -> ApiFuture + Send + Sync>;

    struct ApiServer(JoinHandle<()>);

    impl Drop for ApiServer {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    async fn start_api<F, Fut>(handler: F) -> (String, ApiServer)
    where
        F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Response<Full<Bytes>>> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler: ApiHandler = Arc::new(move |request| Box::pin(handler(request)));
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = handler.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request| {
                        let handler = handler.clone();
                        async move { Ok::<_, Infallible>(handler(request).await) }
                    });
                    let _ = server_http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        (format!("http://{addr}/api/yggdrasil"), ApiServer(task))
    }

    fn response(status: u16, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
        let mut response = Response::new(Full::new(body.into()));
        *response.status_mut() = StatusCode::from_u16(status).unwrap();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        response
    }

    fn empty_response(status: u16) -> Response<Full<Bytes>> {
        let mut response = Response::new(Full::new(Bytes::new()));
        *response.status_mut() = StatusCode::from_u16(status).unwrap();
        response
    }

    async fn body_json<T: for<'de> Deserialize<'de>>(request: Request<Incoming>) -> T {
        let bytes = request.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn generate_key() -> PrivateKey {
        PrivateKey::new(&mut getrandom::SysRng, 1024).unwrap()
    }

    fn test_keys() -> (Vec<u8>, Vec<u8>) {
        let key = generate_key();
        let private = key.to_pkcs1_der().unwrap().as_bytes().to_vec();
        let public = key
            .to_public_key()
            .to_public_key_der()
            .unwrap()
            .as_bytes()
            .to_vec();
        (private, public)
    }

    fn public_key_pem(key: &PrivateKey) -> String {
        let der = key.to_public_key().to_public_key_der().unwrap();
        format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            base64::STANDARD.encode(der.as_bytes())
        )
    }

    fn sign_textures(key: &PrivateKey, value: &str) -> String {
        let digest =
            ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, value.as_bytes());
        let signature = key
            .sign_with_rng(
                &mut getrandom::SysRng,
                Pkcs1v15Sign {
                    hash_len: Some(digest.as_ref().len()),
                    prefix: SHA1_PREFIX.to_vec().into_boxed_slice(),
                },
                digest.as_ref(),
            )
            .unwrap();
        base64::STANDARD.encode(&signature)
    }

    fn query_param(query: &str, key: &str) -> Option<String> {
        query.split('&').find_map(|pair| {
            let (name, value) = pair.split_once('=')?;
            (name == key).then(|| {
                percent_encoding::percent_decode_str(value)
                    .decode_utf8_lossy()
                    .into_owned()
            })
        })
    }

    struct FakeState {
        profile_id: String,
        profile_name: String,
        signing_key: Arc<PrivateKey>,
        public_key_pem: String,
        authenticate_calls: usize,
        refresh_calls: usize,
        join_calls: usize,
        bound_profile: Option<String>,
        joined: HashMap<String, String>,
        latest_server_id: Option<String>,
        single_session: bool,
        has_joined_delay: Duration,
    }

    impl FakeState {
        fn new(signing_key: PrivateKey) -> Self {
            Self {
                profile_id: "0123456789abcdef0123456789abcdef".into(),
                profile_name: "SkinUser".into(),
                public_key_pem: public_key_pem(&signing_key),
                signing_key: Arc::new(signing_key),
                authenticate_calls: 0,
                refresh_calls: 0,
                join_calls: 0,
                bound_profile: None,
                joined: HashMap::new(),
                latest_server_id: None,
                single_session: false,
                has_joined_delay: Duration::ZERO,
            }
        }
    }

    fn fake_handler(
        state: Arc<Mutex<FakeState>>,
    ) -> impl Fn(Request<Incoming>) -> ApiFuture + Send + Sync + 'static {
        move |request| {
            let state = state.clone();
            Box::pin(async move {
                let method = request.method().clone();
                let path = request.uri().path().to_owned();
                let query = request.uri().query().unwrap_or("").to_owned();
                if method == Method::GET && (path == "/api/yggdrasil" || path == "/api/yggdrasil/")
                {
                    let key = state.lock().unwrap().public_key_pem.clone();
                    return response(
                        200,
                        json!({
                            "meta": {"serverName": "Fake Skin"},
                            "skinDomains": ["example.com"],
                            "signaturePublickey": key,
                        })
                        .to_string(),
                    );
                }
                if method == Method::POST && path == "/api/yggdrasil/authserver/authenticate" {
                    let request: AuthenticateRequest = body_json(request).await;
                    let mut state = state.lock().unwrap();
                    if request.username != "user@example.com" || request.password != "password" {
                        return response(
                            403,
                            r#"{"error":"ForbiddenOperationException","errorMessage":"bad credentials"}"#,
                        );
                    }
                    state.authenticate_calls += 1;
                    let id = state.profile_id.clone();
                    let name = state.profile_name.clone();
                    return response(
                        200,
                        json!({
                            "accessToken": "token-1",
                            "clientToken": "client-1",
                            "availableProfiles": [{"id": id, "name": name}],
                            "selectedProfile": {"id": id, "name": name},
                        })
                        .to_string(),
                    );
                }
                if method == Method::POST && path == "/api/yggdrasil/authserver/refresh" {
                    let request: RefreshRequest = body_json(request).await;
                    let mut state = state.lock().unwrap();
                    state.refresh_calls += 1;
                    assert!(request.selected_profile.is_some());
                    let id = state.profile_id.clone();
                    let name = state.profile_name.clone();
                    return response(
                        200,
                        json!({
                            "accessToken": "token-2",
                            "clientToken": "client-1",
                            "selectedProfile": {"id": id, "name": name},
                        })
                        .to_string(),
                    );
                }
                if method == Method::POST
                    && path == "/api/yggdrasil/sessionserver/session/minecraft/join"
                {
                    let request: JoinRequest = body_json(request).await;
                    let mut state = state.lock().unwrap();
                    state.join_calls += 1;
                    state.bound_profile = Some(request.selected_profile.clone());
                    state.latest_server_id = Some(request.server_id.clone());
                    let profile_name = state.profile_name.clone();
                    state.joined.insert(request.server_id, profile_name);
                    return empty_response(204);
                }
                if method == Method::GET
                    && path == "/api/yggdrasil/sessionserver/session/minecraft/hasJoined"
                {
                    let server_id = query_param(&query, "serverId").unwrap_or_default();
                    let username = query_param(&query, "username").unwrap_or_default();
                    let delay = state.lock().unwrap().has_joined_delay;
                    if !delay.is_zero() {
                        sleep(delay).await;
                    }
                    let (found, key, id, name) = {
                        let state = state.lock().unwrap();
                        if state.single_session
                            && state.latest_server_id.as_deref() != Some(server_id.as_str())
                        {
                            return empty_response(204);
                        }
                        let found = state
                            .joined
                            .get(&server_id)
                            .is_some_and(|name| name == &username);
                        (
                            found,
                            state.signing_key.clone(),
                            state.profile_id.clone(),
                            state.profile_name.clone(),
                        )
                    };
                    if !found {
                        return empty_response(204);
                    }
                    let signature = sign_textures(&key, "textures-value");
                    return response(
                        200,
                        json!({
                            "id": id,
                            "name": name,
                            "properties": [
                                {"name": "textures", "value": "textures-value", "signature": signature},
                                {"name": "uploadableTextures", "value": "skin,cape"},
                            ],
                        })
                        .to_string(),
                    );
                }
                empty_response(404)
            })
        }
    }

    async fn fake_api() -> (Arc<Mutex<FakeState>>, String, ApiServer) {
        let state = Arc::new(Mutex::new(FakeState::new(generate_key())));
        let (base, server) = start_api(fake_handler(state.clone())).await;
        (state, base, server)
    }

    fn test_config(api: &str, username: &str, password: &str, player: &str) -> Arc<Config> {
        Arc::new(Config::new(api, username, password, player).unwrap())
    }

    fn auth_config(api: &str, player: &str) -> Arc<Config> {
        test_config(api, "user@example.com", "password", player)
    }

    fn test_auth(api: &str, player: &str) -> Arc<Auth> {
        auth_for(auth_config(api, player)).unwrap()
    }

    #[test]
    fn minecraft_server_id_matches_java_vectors() {
        for (input, want) in [
            ("Notch", "4ed1f46bbe04bc756bcb17c0c7ce3e4632f06a48"),
            ("jeb_", "-7c9d5b0044c130109a5d7b5fb5c317c02b4e28c1"),
            ("simon", "88e16a1019277b15d58faf0541e11910eb756f6"),
        ] {
            assert_eq!(minecraft_server_id(input.as_bytes(), &[], &[]), want);
        }
        assert_eq!(
            minecraft_server_id(b"example-server", b"0123456789abcdef", b"public-key"),
            "-56818c7cbd0f9999536619e49e528251e81227c7"
        );
        assert_eq!(
            minecraft_server_id(b"probe-0", b"0123456789abcdef", b"public-key"),
            "66118b9875f6cce203476bfbfdce212f9f4e6ea"
        );
        assert_eq!(
            minecraft_server_id(b"probe-1", b"0123456789abcdef", b"public-key"),
            "-7763c6317c4f6f18600bdf95e84fefd73d7d4b56"
        );
    }

    #[test]
    fn uuid_normalization_and_equality() {
        let expected: [u8; 16] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef,
        ];
        for value in [
            "01234567-89ab-cdef-0123-456789abcdef",
            "0123456789abcdef0123456789abcdef",
            "0123456789ABCDEF0123456789ABCDEF",
            "01-23456789abcdef0123456789abcdef",
        ] {
            assert_eq!(normalize_minecraft_uuid(value).unwrap(), expected);
        }
        for value in [
            "",
            "not-a-uuid",
            "00112233445566778899aabbccddee",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            "00112233-4455-6677-8899-aabbccddeef",
        ] {
            assert!(normalize_minecraft_uuid(value).is_err(), "{value}");
        }
        assert!(same_yggdrasil_id(
            "01234567-89ab-cdef-0123-456789abcdef",
            "0123456789ABCDEF0123456789ABCDEF"
        ));
        assert!(same_yggdrasil_id(
            "01234567-89AB-CDEF-0123-456789ABCDEF",
            "01234567-89ab-cdef-0123-456789abcdef"
        ));
        assert!(!same_yggdrasil_id(
            "01234567-89ab-cdef-0123-456789abcdef",
            "01234567-89ab-cdef-0123-456789abcdee"
        ));
        assert_eq!(
            format_minecraft_uuid(expected),
            "01234567-89ab-cdef-0123-456789abcdef"
        );
    }

    #[test]
    fn config_endpoint_validation_and_urls() {
        let config = Config::new(
            "  https://skin.example.com/api/yggdrasil/  ",
            "user@example.com",
            "password",
            "SkinUser",
        )
        .unwrap();
        assert_eq!(
            config.base_url_string(),
            "https://skin.example.com/api/yggdrasil"
        );
        assert_eq!(
            config.endpoint(&["authserver", "authenticate"]),
            "https://skin.example.com/api/yggdrasil/authserver/authenticate"
        );
        assert_eq!(
            config.endpoint(&["sessionserver", "session", "minecraft", "join"]),
            "https://skin.example.com/api/yggdrasil/sessionserver/session/minecraft/join"
        );
        let root = Config::new("http://127.0.0.1:1234", "", "", "").unwrap();
        assert_eq!(
            root.endpoint(&["authserver", "authenticate"]),
            "http://127.0.0.1:1234/authserver/authenticate"
        );
        let ipv6 = Config::new("http://[::1]:1234/api/", "", "", "").unwrap();
        assert_eq!(ipv6.base_url_string(), "http://[::1]:1234/api");
        for api in [
            "",
            "ftp://example.com/api/yggdrasil",
            "https://example.com/api/yggdrasil?query=1",
            "https://example.com/api/yggdrasil#fragment",
            "/api/yggdrasil",
            "https:///api/yggdrasil",
        ] {
            assert!(
                Config::new(api, "user", "password", "").is_err(),
                "api {api:?} was accepted"
            );
        }
    }

    #[tokio::test]
    async fn endpoint_metadata_tries_trailing_slash_and_errors_parse() {
        let roots = Arc::new(AtomicUsize::new(0));
        let (base, _server) = start_api({
            let roots = roots.clone();
            move |request| {
                let roots = roots.clone();
                Box::pin(async move {
                    assert_eq!(request.method(), Method::GET);
                    if request.uri().path() == "/api/yggdrasil" {
                        return response(404, r#"{"error":"NotFound"}"#);
                    }
                    roots.fetch_add(1, Ordering::SeqCst);
                    let key = generate_key();
                    response(
                        200,
                        json!({"signaturePublickey": public_key_pem(&key)}).to_string(),
                    )
                })
            }
        })
        .await;
        let config = Config::new(&format!("{base}/"), "", "", "").unwrap();
        let client = HttpClient::new();
        let metadata = config.metadata(&client).await.unwrap();
        assert!(!metadata.signature_public_key.is_empty());
        assert_eq!(roots.load(Ordering::SeqCst), 1);

        let (error_base, _error_server) =
            start_api(|_| Box::pin(async { response(503, r#"{"error":"ServiceUnavailable"}"#) }))
                .await;
        let bad = Config::new(&format!("{error_base}/missing"), "", "", "").unwrap();
        let error = bad.metadata(&client).await.unwrap_err();
        assert!(error.to_string().contains("yggdrasil metadata"));
        assert!(!error.is_forbidden());
    }

    #[tokio::test]
    async fn json_error_parsing_forbidden_and_body_limit() {
        let (base, _server) = start_api(|request| {
            Box::pin(async move {
                match request.uri().path() {
                    "/api/yggdrasil/authserver/authenticate" => response(
                        403,
                        r#"{"error":"ForbiddenOperationException","errorMessage":"bad credentials"}"#,
                    ),
                    "/api/yggdrasil/authserver/refresh" => {
                        response(500, r#"{"error":"InternalError","errorMessage":"boom"}"#)
                    }
                    "/api/yggdrasil/sessionserver/session/minecraft/hasJoined" => {
                        response(400, r#"{"errorMessage":"no code"}"#)
                    }
                    _ => response(404, ""),
                }
            })
        })
        .await;
        let config = auth_config(&base, "");
        let client = HttpClient::new();
        let error = config
            .has_joined(&client, "SkinUser", "server")
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "yggdrasil hasJoined: 400 Bad Request: no code"
        );
        let error = config.authenticate(&client, "").await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "yggdrasil authenticate: ForbiddenOperationException: bad credentials"
        );
        assert!(error.is_forbidden());

        let forbidden_code = Error::api(400, "ForbiddenOperationException".into(), String::new());
        assert!(forbidden_code.is_forbidden());
        let forbidden_status = Error::api(403, "Other".into(), String::new());
        assert!(forbidden_status.is_forbidden());
        let plain = Error::api(401, "Unauthorized".into(), String::new());
        assert!(!plain.is_forbidden());

        let (big_base, _big_server) = start_api(|_| {
            Box::pin(async {
                let mut body = vec![b' '; MAX_BODY_SIZE + 1024];
                body.extend_from_slice(b"{\"error\":\"late\"}");
                response(403, body)
            })
        })
        .await;
        let big = auth_config(&big_base, "");
        let error = big.authenticate(&client, "").await.unwrap_err();
        // Only the first MiB is read, exactly like io.LimitReader in Go.
        assert_eq!(error.to_string(), "yggdrasil authenticate: 403 Forbidden");
        assert!(error.is_forbidden());
    }

    #[tokio::test]
    async fn authenticate_caches_token_and_selects_player() {
        let (state, base, _server) = fake_api().await;
        let auth = test_auth(&base, "SkinUser");
        let token = auth.login().await.unwrap();
        assert_eq!(token.profile.id, state.lock().unwrap().profile_id);
        assert_eq!(token.profile.name, "SkinUser");
        auth.login().await.unwrap();
        {
            let guard = state.lock().unwrap();
            assert_eq!(guard.authenticate_calls, 1);
            assert_eq!(guard.refresh_calls, 0);
        }

        let state = Arc::new(Mutex::new(FakeState::new(generate_key())));
        let state_for_handler = state.clone();
        let (base, _server) = start_api(move |request| {
            let state = state_for_handler.clone();
            Box::pin(async move {
                let path = request.uri().path();
                if path == "/api/yggdrasil/authserver/authenticate" {
                    return response(
                        200,
                        json!({
                            "accessToken": "token-1",
                            "clientToken": "client-1",
                            "availableProfiles": [
                                {"id": "0123456789abcdef0123456789abcdef", "name": "FirstPlayer"},
                                {"id": "fedcba9876543210fedcba9876543210", "name": "SecondPlayer"},
                            ],
                        })
                        .to_string(),
                    );
                }
                if path == "/api/yggdrasil/authserver/refresh" {
                    let request: RefreshRequest = body_json(request).await;
                    let selected = request.selected_profile.unwrap();
                    assert_eq!(selected.name, "SecondPlayer");
                    state.lock().unwrap().refresh_calls += 1;
                    return response(
                        200,
                        json!({
                            "accessToken": "token-2",
                            "clientToken": "client-1",
                            "selectedProfile": {"id": "fedcba9876543210fedcba9876543210", "name": "SecondPlayer"},
                        })
                        .to_string(),
                    );
                }
                empty_response(404)
            })
        })
        .await;
        let auth = test_auth(&base, "SecondPlayer");
        let token = auth.login().await.unwrap();
        assert_eq!(token.profile.name, "SecondPlayer");
        assert_eq!(token.access_token, "token-2");
        assert_eq!(state.lock().unwrap().refresh_calls, 1);

        // Case-insensitive player selection.
        let state = Arc::new(Mutex::new(FakeState::new(generate_key())));
        let state_for_handler = state.clone();
        let (base, _server) = start_api(move |request| {
            let state = state_for_handler.clone();
            Box::pin(async move {
                let path = request.uri().path();
                if path == "/api/yggdrasil/authserver/authenticate" {
                    return response(
                        200,
                        json!({
                            "accessToken": "token-1",
                            "clientToken": "client-1",
                            "availableProfiles": [{"id": "0123456789abcdef0123456789abcdef", "name": "SkinUser"}],
                        })
                        .to_string(),
                    );
                }
                if path == "/api/yggdrasil/authserver/refresh" {
                    state.lock().unwrap().refresh_calls += 1;
                    return response(
                        200,
                        json!({
                            "accessToken": "token-2",
                            "clientToken": "client-1",
                            "selectedProfile": {"id": "0123456789abcdef0123456789abcdef", "name": "SkinUser"},
                        })
                        .to_string(),
                    );
                }
                empty_response(404)
            })
        })
        .await;
        let token = test_auth(&base, "skinuser").login().await.unwrap();
        assert_eq!(token.profile.name, "SkinUser");
        assert_eq!(state.lock().unwrap().refresh_calls, 1);
    }

    #[tokio::test]
    async fn rejects_multiple_profiles_and_bad_selection() {
        let (base, _server) = start_api(|_| {
            Box::pin(async {
                response(
                    200,
                    r#"{"accessToken":"token-1","clientToken":"client-1","availableProfiles":[{"id":"0123456789abcdef0123456789abcdef","name":"FirstPlayer"},{"id":"fedcba9876543210fedcba9876543210","name":"SecondPlayer"}]}"#,
                )
            })
        })
        .await;
        let error = test_auth(&base, "").login().await.unwrap_err();
        assert!(error.to_string().contains("multiple profiles"));
        let error = test_auth(&base, "Missing").login().await.unwrap_err();
        assert!(error.to_string().contains("not available"));
    }

    #[tokio::test]
    async fn verifies_textures_signature_and_key_rotation() {
        let state = Arc::new(Mutex::new(FakeState::new(generate_key())));
        let (base, _server) = start_api(fake_handler(state.clone())).await;
        let auth = test_auth(&base, "SkinUser");

        let sign = |key: &PrivateKey, value: &str, signed: bool| LoginProfile {
            username: "SkinUser".into(),
            uuid: normalize_minecraft_uuid("0123456789abcdef0123456789abcdef").unwrap(),
            properties: vec![LoginProperty {
                name: "textures".into(),
                value: value.into(),
                signature: if signed {
                    sign_textures(key, value)
                } else {
                    String::new()
                },
                signed,
            }],
        };

        let key = state.lock().unwrap().signing_key.clone();
        let valid = sign(&key, "textures-value", true);
        auth.verify_login_profile(&valid).await.unwrap();

        let mut tampered = valid.clone();
        tampered.properties[0].value = "tampered-value".into();
        assert!(auth.verify_login_profile(&tampered).await.is_err());

        let unsigned = LoginProfile {
            username: "SkinUser".into(),
            uuid: valid.uuid,
            properties: vec![LoginProperty {
                name: "textures".into(),
                value: "textures-value".into(),
                signature: String::new(),
                signed: false,
            }],
        };
        assert!(auth.verify_login_profile(&unsigned).await.is_err());
        let missing = LoginProfile {
            username: "SkinUser".into(),
            uuid: valid.uuid,
            properties: Vec::new(),
        };
        assert!(auth.verify_login_profile(&missing).await.is_err());

        // Unpadded Base64 signatures are accepted as a fallback.
        let mut unpadded = valid.clone();
        unpadded.properties[0].signature = unpadded.properties[0]
            .signature
            .trim_end_matches('=')
            .into();
        auth.verify_login_profile(&unpadded).await.unwrap();

        let rotated = generate_key();
        {
            let mut state = state.lock().unwrap();
            state.public_key_pem = public_key_pem(&rotated);
            state.signing_key = Arc::new(rotated.clone());
        }
        auth.verify_login_profile(&sign(&rotated, "textures-value", true))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn parses_pem_and_base64_signature_public_keys() {
        let key = generate_key();
        let pem = public_key_pem(&key);
        let parsed = parse_yggdrasil_public_key(&pem).unwrap();
        assert_eq!(parsed, key.to_public_key());
        let der = key.to_public_key().to_public_key_der().unwrap();
        let raw = base64::STANDARD.encode(der.as_bytes());
        let wrapped = raw
            .as_bytes()
            .chunks(16)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            parse_yggdrasil_public_key(&wrapped).unwrap(),
            key.to_public_key()
        );
        assert!(parse_yggdrasil_public_key("  ").is_err());
        assert!(parse_yggdrasil_public_key("not base64").is_err());
    }

    #[tokio::test]
    async fn join_retries_after_forbidden_only() {
        let authenticate_calls = Arc::new(AtomicUsize::new(0));
        let join_calls = Arc::new(AtomicUsize::new(0));
        let (base, _server) = start_api({
            let authenticate_calls = authenticate_calls.clone();
            let join_calls = join_calls.clone();
            move |request| {
                let authenticate_calls = authenticate_calls.clone();
                let join_calls = join_calls.clone();
                Box::pin(async move {
                    let path = request.uri().path().to_owned();
                    if path == "/api/yggdrasil/authserver/authenticate" {
                        let call = authenticate_calls.fetch_add(1, Ordering::SeqCst) + 1;
                        return response(
                            200,
                            json!({
                                "accessToken": format!("token-{call}"),
                                "clientToken": "client-1",
                                "availableProfiles": [{"id": "0123456789abcdef0123456789abcdef", "name": "SkinUser"}],
                                "selectedProfile": {"id": "0123456789abcdef0123456789abcdef", "name": "SkinUser"},
                            })
                            .to_string(),
                        );
                    }
                    if path == "/api/yggdrasil/sessionserver/session/minecraft/join" {
                        let call = join_calls.fetch_add(1, Ordering::SeqCst) + 1;
                        if call == 1 {
                            return response(
                                403,
                                r#"{"error":"ForbiddenOperationException","errorMessage":"Invalid token"}"#,
                            );
                        }
                        return empty_response(204);
                    }
                    empty_response(404)
                })
            }
        })
        .await;
        let auth = test_auth(&base, "SkinUser");
        let token = auth
            .join("0123456789abcdef0123456789abcdef01234567")
            .await
            .unwrap();
        assert_eq!(token.access_token, "token-2");
        assert_eq!(authenticate_calls.load(Ordering::SeqCst), 2);
        assert_eq!(join_calls.load(Ordering::SeqCst), 2);

        let authenticate_calls = Arc::new(AtomicUsize::new(0));
        let join_calls = Arc::new(AtomicUsize::new(0));
        let (base, _server) = start_api({
            let authenticate_calls = authenticate_calls.clone();
            let join_calls = join_calls.clone();
            move |request| {
                let authenticate_calls = authenticate_calls.clone();
                let join_calls = join_calls.clone();
                Box::pin(async move {
                    let path = request.uri().path().to_owned();
                    if path == "/api/yggdrasil/authserver/authenticate" {
                        authenticate_calls.fetch_add(1, Ordering::SeqCst);
                        return response(
                            200,
                            r#"{"accessToken":"token-1","clientToken":"client-1","availableProfiles":[{"id":"0123456789abcdef0123456789abcdef","name":"SkinUser"}],"selectedProfile":{"id":"0123456789abcdef0123456789abcdef","name":"SkinUser"}}"#,
                        );
                    }
                    if path == "/api/yggdrasil/sessionserver/session/minecraft/join" {
                        join_calls.fetch_add(1, Ordering::SeqCst);
                        return response(
                            500,
                            r#"{"error":"InternalError","errorMessage":"down"}"#,
                        );
                    }
                    empty_response(404)
                })
            }
        })
        .await;
        let error = test_auth(&base, "SkinUser")
            .join("0123456789abcdef0123456789abcdef01234567")
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("yggdrasil join: InternalError: down")
        );
        assert_eq!(authenticate_calls.load(Ordering::SeqCst), 1);
        assert_eq!(join_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn has_joined_profiles_properties_and_verification_errors() {
        let (state, base, _server) = fake_api().await;
        let verifier = verifier_for(&base).unwrap();
        let uuid = normalize_minecraft_uuid("0123456789abcdef0123456789abcdef").unwrap();
        let server_id = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            verifier.has_joined("SkinUser", server_id).await.unwrap(),
            None
        );

        let key = {
            let mut guard = state.lock().unwrap();
            guard.joined.insert(server_id.into(), "SkinUser".into());
            guard.latest_server_id = None;
            guard.signing_key.clone()
        };
        let profile = verify_login(&verifier, "SkinUser", uuid, server_id)
            .await
            .unwrap();
        assert_eq!(profile.username, "SkinUser");
        assert_eq!(profile.uuid, uuid);
        assert_eq!(profile.properties.len(), 2);
        assert!(profile.properties[0].signed);
        assert!(!profile.properties[1].signed);
        let textures = profile.textures().unwrap();
        let public_key = key.to_public_key();
        verify_yggdrasil_property(&public_key, &textures.value, &textures.signature).unwrap();

        let other_uuid = normalize_minecraft_uuid("fedcba9876543210fedcba9876543210").unwrap();
        let error = verify_login(&verifier, "SkinUser", other_uuid, server_id)
            .await
            .unwrap_err();
        assert!(error.is_verification_rejection());
        assert!(error.to_string().contains(": uuid"));

        let (name_base, _name_server) = start_api(|_| {
            Box::pin(async {
                response(
                    200,
                    json!({
                        "id": "0123456789abcdef0123456789abcdef",
                        "name": "SkinUser",
                        "properties": [],
                    })
                    .to_string(),
                )
            })
        })
        .await;
        let name_verifier = verifier_for(&name_base).unwrap();
        let error = verify_login(&name_verifier, "OtherUser", uuid, server_id)
            .await
            .unwrap_err();
        assert!(error.is_verification_rejection());
        assert!(error.to_string().contains(": name"));

        let (error_base, _error_server) =
            start_api(|_| Box::pin(async { response(500, r#"{"error":"InternalError"}"#) })).await;
        let error_verifier = verifier_for(&error_base).unwrap();
        let error = verify_login(&error_verifier, "SkinUser", uuid, server_id)
            .await
            .unwrap_err();
        assert!(!error.is_verification_rejection());
        assert!(error.to_string().contains("InternalError"));

        // The first poll returns no profile; a later poll sees the join.
        let calls = Arc::new(AtomicUsize::new(0));
        let (poll_base, _poll_server) = start_api({
            let calls = calls.clone();
            move |_| {
                let calls = calls.clone();
                Box::pin(async move {
                    if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        return empty_response(204);
                    }
                    response(
                        200,
                        json!({
                            "id": "0123456789abcdef0123456789abcdef",
                            "name": "SkinUser",
                            "properties": [],
                        })
                        .to_string(),
                    )
                })
            }
        })
        .await;
        let poll_verifier = verifier_for(&poll_base).unwrap();
        let profile = verify_login(&poll_verifier, "SkinUser", uuid, "server")
            .await
            .unwrap();
        assert_eq!(profile.username, "SkinUser");
        assert!(calls.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn verifier_and_auth_caches_reuse_process_wide_state() {
        let first = verifier_for("https://skin.example.com/api/yggdrasil").unwrap();
        let second = verifier_for("https://skin.example.com/api/yggdrasil/").unwrap();
        assert!(Arc::ptr_eq(&first, &second));

        let config = test_config(
            "https://skin.example.com/api/yggdrasil/",
            "cache@example.com",
            "secret-password",
            "",
        );
        let auth1 = auth_for(config.clone()).unwrap();
        let auth2 = auth_for(test_config(
            "https://skin.example.com/api/yggdrasil",
            "cache@example.com",
            "secret-password",
            "",
        ))
        .unwrap();
        assert!(Arc::ptr_eq(&auth1, &auth2));
        let cache = AUTH_CACHE.lock().unwrap();
        assert!(cache.keys().all(|key| !key.contains("secret-password")));
        drop(cache);
        let missing = auth_for(test_config(
            "https://skin.example.com/api/yggdrasil",
            "",
            "",
            "",
        ));
        assert!(missing.is_err());
    }

    #[test]
    fn allow_list_normalizes_and_rejects_bad_lengths() {
        let entries = vec![
            xmc::YggdrasilAllow {
                uuid: vec![
                    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89,
                    0xab, 0xcd, 0xef,
                ],
                name: "TestUser".into(),
            },
            xmc::YggdrasilAllow {
                uuid: vec![
                    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89,
                    0xab, 0xcd, 0xef,
                ],
                name: "Duplicate".into(),
            },
            xmc::YggdrasilAllow {
                uuid: vec![
                    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0xfe, 0xdc, 0xba, 0x98, 0x76,
                    0x54, 0x32, 0x10,
                ],
                name: "Other".into(),
            },
        ];
        let allow = allow_from_config(&entries).unwrap();
        assert_eq!(allow.len(), 2);
        let first = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef,
        ];
        assert_eq!(allow.get(&first).map(String::as_str), Some("TestUser"));
        assert!(
            allow_from_config(&[xmc::YggdrasilAllow {
                uuid: vec![1, 2, 3],
                name: String::new(),
            }])
            .is_err()
        );
        assert!(allow_from_config(&[]).unwrap().is_empty());
    }

    #[test]
    fn property_list_from_yggdrasil_preserves_signed_flag() {
        let properties = property_list_from_yggdrasil(vec![
            Property {
                name: "textures".into(),
                value: "value".into(),
                signature: "signature".into(),
            },
            Property {
                name: "uploadableTextures".into(),
                value: "skin,cape".into(),
                signature: String::new(),
            },
        ]);
        assert!(properties[0].signed);
        assert_eq!(properties[0].signature, "signature");
        assert!(!properties[1].signed);
        let profile = LoginProfile {
            username: "SkinUser".into(),
            uuid: [0; 16],
            properties,
        };
        assert!(
            profile
                .textures()
                .is_some_and(|textures| textures.value == "value")
        );
    }

    fn yggdrasil_proto(api: &str) -> xmc::Yggdrasil {
        xmc::Yggdrasil {
            api: api.into(),
            ..Default::default()
        }
    }

    fn server_config(api: &str, keys: &(Vec<u8>, Vec<u8>)) -> XmcConfig {
        XmcConfig {
            password: String::new(),
            rsa_private_key: keys.0.clone(),
            rsa_public_key: keys.1.clone(),
            hostname: "localhost".into(),
            profiles: Vec::new(),
            paddings: Vec::new(),
            yggdrasil: Some(yggdrasil_proto(api)),
            no_padding: true,
            data_channel: "xmc:data".into(),
            padding_channel: "xmc:pad".into(),
            protocol_version: 777,
        }
    }

    fn client_config(api: &str, player: &str) -> XmcConfig {
        XmcConfig {
            password: String::new(),
            rsa_private_key: Vec::new(),
            rsa_public_key: Vec::new(),
            hostname: "localhost".into(),
            profiles: Vec::new(),
            paddings: Vec::new(),
            yggdrasil: Some(xmc::Yggdrasil {
                api: api.into(),
                username: "user@example.com".into(),
                password: "password".into(),
                player: player.into(),
                allow: Vec::new(),
            }),
            no_padding: true,
            data_channel: "xmc:data".into(),
            padding_channel: "xmc:pad".into(),
            protocol_version: 777,
        }
    }

    #[tokio::test]
    async fn handshake_with_yggdrasil_client_and_server() {
        timeout(Duration::from_secs(10), async {
            let (state, api, _api_server) = fake_api().await;
            let keys = test_keys();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server_plan = Arc::new(Plan::new(server_config(&api, &keys)).unwrap());
            let client_plan = Arc::new(Plan::new(client_config(&api, "SkinUser")).unwrap());

            let server_task = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut server = server_plan.server(Box::new(stream)).await.unwrap().unwrap();
                let mut request = [0_u8; 12];
                server.read_exact(&mut request).await.unwrap();
                assert_eq!(&request, b"hello server");
                server.write_all(b"hello client").await.unwrap();
                server.flush().await.unwrap();
                tokio::task::yield_now().await;
            });

            let socket = TcpStream::connect(addr).await.unwrap();
            let mut client = client_plan.client(Box::new(socket)).await.unwrap();
            client.write_all(b"hello server").await.unwrap();
            client.flush().await.unwrap();
            let mut reply = [0_u8; 12];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"hello client");
            server_task.await.unwrap();

            let state = state.lock().unwrap();
            assert_eq!(state.join_calls, 1);
            assert_eq!(
                state.bound_profile.as_deref(),
                Some("0123456789abcdef0123456789abcdef")
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn concurrent_logins_are_serialized_per_account() {
        timeout(Duration::from_secs(10), async {
            let (state, api, _api_server) = fake_api().await;
            {
                let mut state = state.lock().unwrap();
                state.single_session = true;
                state.has_joined_delay = Duration::from_millis(20);
            }
            let keys = test_keys();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server_plan = Arc::new(Plan::new(server_config(&api, &keys)).unwrap());
            let client_plan = Arc::new(Plan::new(client_config(&api, "SkinUser")).unwrap());

            const LOGINS: usize = 4;
            let accept_task = tokio::spawn({
                let server_plan = server_plan.clone();
                async move {
                    let mut tasks = Vec::new();
                    for _ in 0..LOGINS {
                        let (stream, _) = listener.accept().await.unwrap();
                        let plan = server_plan.clone();
                        tasks.push(tokio::spawn(async move {
                            let mut server = plan.server(Box::new(stream)).await.unwrap().unwrap();
                            let mut data = [0_u8; 4];
                            server.read_exact(&mut data).await.unwrap();
                            assert_eq!(&data, b"ping");
                            server.write_all(b"ok").await.unwrap();
                            server.flush().await.unwrap();
                            tokio::task::yield_now().await;
                        }));
                    }
                    for task in tasks {
                        task.await.unwrap();
                    }
                }
            });

            let mut clients = Vec::new();
            for _ in 0..LOGINS {
                let plan = client_plan.clone();
                clients.push(tokio::spawn(async move {
                    let socket = TcpStream::connect(addr).await.unwrap();
                    let mut client = plan.client(Box::new(socket)).await.unwrap();
                    client.write_all(b"ping").await.unwrap();
                    client.flush().await.unwrap();
                    let mut reply = [0_u8; 2];
                    client.read_exact(&mut reply).await.unwrap();
                    assert_eq!(&reply, b"ok");
                }));
            }
            for client in clients {
                client.await.unwrap();
            }
            accept_task.await.unwrap();
            assert_eq!(state.lock().unwrap().join_calls, LOGINS);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn yggdrasil_allow_list_rejects_unlisted_player() {
        timeout(Duration::from_secs(10), async {
            let (_state, api, _api_server) = fake_api().await;
            let keys = test_keys();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mut server = server_config(&api, &keys);
            server.yggdrasil = Some(xmc::Yggdrasil {
                api: api.clone(),
                allow: vec![xmc::YggdrasilAllow {
                    uuid: vec![0xfe; 16],
                    name: "OtherPlayer".into(),
                }],
                ..Default::default()
            });
            let server_plan = Arc::new(Plan::new(server).unwrap());
            let client_plan = Arc::new(Plan::new(client_config(&api, "SkinUser")).unwrap());
            let server_task = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let result = server_plan.server(Box::new(stream)).await;
                assert!(matches!(result, Ok(None)));
            });
            let socket = TcpStream::connect(addr).await.unwrap();
            let mut client = client_plan.client(Box::new(socket)).await;
            if let Ok(client) = &mut client {
                let _ = client.write_all(b"x").await;
                let _ = client.flush().await;
                let mut byte = [0_u8; 1];
                let _ = client.read(&mut byte).await;
            }
            server_task.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn client_login_failure_is_reported() {
        let keys = test_keys();
        let api = "http://127.0.0.1:1/api/yggdrasil";
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_plan = Arc::new(Plan::new(server_config(api, &keys)).unwrap());
        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = server_plan.server(Box::new(stream)).await;
        });
        let client_plan = Arc::new(Plan::new(client_config(api, "")).unwrap());
        let socket = TcpStream::connect(addr).await.unwrap();
        let result = timeout(Duration::from_secs(5), client_plan.client(Box::new(socket)))
            .await
            .unwrap();
        assert!(result.is_err());
        let _ = server_task.await;
    }

    #[test]
    fn plan_validation_accepts_yggdrasil_and_rejects_bad_configuration() {
        let keys = test_keys();
        let plan = Plan::new(server_config(
            "https://skin.example.com/api/yggdrasil",
            &keys,
        ));
        assert!(plan.is_ok());
        let bad_api = Plan::new(server_config("ftp://skin.example.com/api/yggdrasil", &keys));
        assert!(bad_api.is_err());
        let mut no_keys = server_config("https://skin.example.com/api/yggdrasil", &keys);
        no_keys.rsa_private_key.clear();
        no_keys.rsa_public_key.clear();
        assert!(Plan::new(no_keys).is_ok());
        let mut bad_allow = server_config("https://skin.example.com/api/yggdrasil", &keys);
        bad_allow.yggdrasil = Some(xmc::Yggdrasil {
            api: "https://skin.example.com/api/yggdrasil".into(),
            allow: vec![xmc::YggdrasilAllow {
                uuid: vec![1, 2, 3],
                name: String::new(),
            }],
            ..Default::default()
        });
        assert!(Plan::new(bad_allow).is_err());
    }
}
