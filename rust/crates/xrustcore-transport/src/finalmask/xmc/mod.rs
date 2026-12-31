//! TCP FinalMask for protocol rows 767..777. After Login Acknowledged
//! the tunnel stays in Configuration and transports custom payloads.

mod padding;
mod stream;
mod wire;
mod yggdrasil;

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Arc, LazyLock, Mutex, OnceLock},
    time::Duration,
};

use rsa::{
    Pkcs1v15Encrypt, PrivateKey, PublicKey, pkcs1::DecodeRsaPrivateKey, pkcs8::DecodePublicKey,
    traits::PublicKeyParts,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf, split},
    net::TcpStream,
    time::{Instant, timeout},
};
use xrustcore_util::fill_random;
use zeroize::Zeroizing;

use super::{BoxStream, InvalidMask, StreamAddr, TransportError, XmcConfig, XmcProfile, ip_socket};
use wire::{Wire, bad, custom, field, put, take};
pub use wire::{put_varint, varint};

type Reader = Wire<BufReader<ReadHalf<BoxStream>>>;
type Writer = Wire<WriteHalf<BoxStream>>;

const LATEST: u32 = 777;
const VERSIONS: [&str; 11] = [
    "1.21.1", "1.21.3", "1.21.4", "1.21.5", "1.21.6", "1.21.8", "1.21.9", "1.21.11", "26.1",
    "26.2", "26.3",
];

pub fn version_name(protocol: u32) -> Option<&'static str> {
    VERSIONS.get(protocol.checked_sub(767)? as usize).copied()
}

fn channel(name: &mut String, fallback: &str) -> Result<(), TransportError> {
    if name.is_empty() {
        *name = fallback.to_owned();
    }
    let valid = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b);
    if name.len() > 128
        || !name.split_once(':').is_some_and(|(ns, path)| {
            !matches!(ns, "" | ".." | "minecraft")
                && !path.is_empty()
                && ns.bytes().all(valid)
                && path.bytes().all(|b| valid(b) || b == b'/')
        })
    {
        return Err(InvalidMask("invalid XMC channel"));
    }
    Ok(())
}

pub(super) struct Plan {
    config: XmcConfig,
    public: Option<Arc<PublicKey>>,
    private: Option<Arc<PrivateKey>>,
    yggdrasil: Option<Arc<yggdrasil::Config>>,
    yggdrasil_verifier: Option<Arc<yggdrasil::Verifier>>,
    yggdrasil_allow: HashMap<[u8; 16], String>,
}

struct Link {
    reader: Reader,
    writer: Writer,
    peer: Option<StreamAddr>,
    local: Option<StreamAddr>,
}

impl Link {
    fn new(stream: BoxStream) -> io::Result<Self> {
        let peer = stream.peer_addr()?;
        let local = stream.local_addr()?;
        let (reader, writer) = split(stream);
        Ok(Self {
            reader: Wire::new(BufReader::new(reader)),
            writer: Wire::new(writer),
            peer,
            local,
        })
    }

    fn enable(&mut self, secret: &[u8; 16]) {
        self.reader.enable(secret);
        self.writer.enable(secret);
    }
}

impl Plan {
    pub(super) fn new(mut c: XmcConfig) -> Result<Self, TransportError> {
        if c.protocol_version != 0 && version_name(c.protocol_version).is_none() {
            return Err(InvalidMask("unsupported XMC protocol version"));
        }
        let legacy = c.yggdrasil.is_none();
        let invalid_profile = |p: &XmcProfile| {
            p.uuid.len() != 16
                || !(3..=16).contains(&p.username.len())
                || !p
                    .username
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                || !(1..=4096).contains(&p.textures_value.len())
                || !(1..=4096).contains(&p.textures_signature.len())
        };
        if c.hostname.len() > 4096
            || c.profiles.iter().any(invalid_profile)
            || legacy && (!(1..=113).contains(&c.password.len()) || c.profiles.is_empty())
        {
            return Err(InvalidMask("invalid XMC profile, hostname or password"));
        }
        channel(&mut c.data_channel, "xmc:data")?;
        channel(&mut c.padding_channel, "xmc:pad")?;
        if c.data_channel == c.padding_channel {
            return Err(InvalidMask("duplicate XMC channels"));
        }
        padding::validate(&c)?;
        let bad_key = |_| InvalidMask("invalid XMC RSA public key");
        if c.rsa_public_key.len() > 1024 || c.rsa_private_key.len() > 4096 {
            return Err(InvalidMask("oversized XMC RSA key"));
        }
        let public = if c.rsa_public_key.is_empty() {
            if legacy {
                return Err(InvalidMask("invalid XMC RSA public key"));
            }
            None
        } else {
            Some(Arc::new(
                PublicKey::from_public_key_der(&c.rsa_public_key).map_err(bad_key)?,
            ))
        };
        let private = if c.rsa_private_key.is_empty() {
            None
        } else {
            let key = PrivateKey::from_pkcs1_der(&c.rsa_private_key)
                .map_err(|_| InvalidMask("invalid XMC RSA private key"))?;
            if let Some(public) = &public
                && key.as_public_key() != public.as_ref()
            {
                return Err(InvalidMask("XMC RSA keys do not match"));
            }
            Some(Arc::new(key))
        };
        let yggdrasil = yggdrasil::plan_yggdrasil(&c)?;
        Ok(Self {
            config: c,
            public,
            private,
            yggdrasil: yggdrasil.config,
            yggdrasil_verifier: yggdrasil.verifier,
            yggdrasil_allow: yggdrasil.allow,
        })
    }

    pub(super) async fn client(
        self: &Arc<Self>,
        stream: BoxStream,
    ) -> Result<BoxStream, TransportError> {
        let auth = match &self.yggdrasil {
            Some(config) => Some(
                yggdrasil::auth_for(config.clone()).map_err(|e| io::Error::other(e.to_string()))?,
            ),
            None => None,
        };
        let mut link = Link::new(stream)?;
        let peer = ip_socket(link.peer.clone());
        let host = if self.config.hostname.is_empty() {
            peer.map(|p| p.ip().to_string()).unwrap_or_default()
        } else {
            self.config.hostname.clone()
        };
        let version = match (self.config.protocol_version, peer) {
            (0, Some(addr)) => detect(addr, &host).await?,
            (0, None) => LATEST,
            (v, _) => v,
        };
        let hello = intention(version, &host, peer.map_or(25565, |p| p.port()), 2);
        link.writer.send(0, &hello).await?;
        let mut login_guard = match &auth {
            Some(auth) => Some(auth.lock_login().await),
            None => None,
        };
        let legacy_profile = if auth.is_none() {
            Some(fastrand::choice(self.config.profiles.iter()).ok_or_else(bad)?)
        } else {
            None
        };
        let (mut selected_username, mut selected_uuid) = if let Some(auth) = &auth {
            let token = auth
                .login()
                .await
                .map_err(|e| io::Error::other(format!("yggdrasil login: {e}")))?;
            let uuid = yggdrasil::normalize_minecraft_uuid(&token.profile.id)
                .map_err(|e| io::Error::other(format!("yggdrasil login: {e}")))?;
            (token.profile.name, uuid)
        } else {
            let profile = legacy_profile.ok_or_else(bad)?;
            let uuid = profile.uuid.as_slice().try_into().map_err(|_| bad())?;
            (profile.username.clone(), uuid)
        };
        let mut login = Vec::new();
        put(selected_username.as_bytes(), &mut login);
        login.extend_from_slice(&selected_uuid);
        link.writer.send(0, &login).await?;
        let mut encrypted = false;
        for _ in 0..64 {
            let (id, body) = link.reader.read().await?;
            let mut fields = body.as_slice();
            match id {
                0 => {
                    if let Some(addr) = peer {
                        CACHE
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&addr);
                    }
                    return Err(rejected().into());
                }
                1 if !encrypted => {
                    let server_id = field(&mut fields)?.to_vec();
                    let public_key = field(&mut fields)?.to_vec();
                    let token = field(&mut fields)?.to_vec();
                    if token.len() != 4 || fields.len() != 1 {
                        return Err(bad().into());
                    }
                    let should_authenticate = match fields[0] {
                        0 => false,
                        1 => true,
                        _ => return Err(bad().into()),
                    };
                    let server_key = if auth.is_some() {
                        if !should_authenticate {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "server asked the client not to authenticate: offline-mode servers are not supported",
                            )
                            .into());
                        }
                        let key = PublicKey::from_public_key_der(&public_key).map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("parse server public key: {e}"),
                            )
                        })?;
                        if key.n().bit_width() < 1024 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "server public key is too short: {} bits",
                                    key.n().bit_width()
                                ),
                            )
                            .into());
                        }
                        Arc::new(key)
                    } else {
                        if public_key != self.config.rsa_public_key {
                            return Err(rejected().into());
                        }
                        self.public
                            .clone()
                            .ok_or(InvalidMask("invalid XMC RSA public key"))?
                    };
                    let mut secret = Zeroizing::new([0; 16]);
                    fill_random(&mut *secret)?;
                    let mut challenge = Zeroizing::new(token);
                    if auth.is_none() {
                        challenge.extend_from_slice(self.config.password.as_bytes());
                    }
                    let encrypt = |p: &[u8]| {
                        server_key
                            .encrypt(&mut getrandom::SysRng, Pkcs1v15Encrypt, p)
                            .map_err(io::Error::other)
                    };
                    let mut key = Vec::new();
                    put(&encrypt(secret.as_slice())?, &mut key);
                    put(&encrypt(&challenge)?, &mut key);
                    link.writer.send(1, &key).await?;
                    link.enable(&secret);
                    encrypted = true;
                    if let Some(auth) = &auth {
                        let server_id_hash = yggdrasil::minecraft_server_id(
                            &server_id,
                            secret.as_slice(),
                            &public_key,
                        );
                        let token = auth.join(&server_id_hash).await.map_err(|e| {
                            io::Error::other(format!("yggdrasil session join: {e}"))
                        })?;
                        selected_uuid = yggdrasil::normalize_minecraft_uuid(&token.profile.id)
                            .map_err(|e| {
                                io::Error::other(format!("yggdrasil session join: {e}"))
                            })?;
                        selected_username = token.profile.name;
                    }
                }
                2 if encrypted => {
                    if let Some(auth) = &auth {
                        let received = parse_login_finished(&mut fields, version)?;
                        drop(login_guard.take());
                        if received.username != selected_username || received.uuid != selected_uuid
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "login profile mismatch",
                            )
                            .into());
                        }
                        auth.verify_login_profile(&received)
                            .await
                            .map_err(|e| io::Error::other(format!("verify login profile: {e}")))?;
                    } else {
                        let profile = legacy_profile.ok_or_else(bad)?;
                        verify_profile(profile, fields, version)?;
                        drop(login_guard.take());
                    }
                    link.writer.send(3, &[]).await?;
                    return stream::start(link, self.clone(), true)
                        .await
                        .map_err(Into::into);
                }
                3 if !link.reader.compressed => {
                    if varint(&mut fields)? as i32 >= 0 {
                        link.reader.compressed = true;
                        link.writer.compressed = true;
                    }
                }
                4 => {
                    let mut response = Vec::new();
                    put_varint(varint(&mut fields)?, &mut response);
                    response.push(0);
                    link.writer.send(2, &response).await?;
                }
                5 => {
                    link.writer
                        .send(
                            4,
                            &custom(
                                std::str::from_utf8(field(&mut fields)?).map_err(|_| bad())?,
                                &[0],
                            ),
                        )
                        .await?
                }
                _ => return Err(bad().into()),
            }
        }
        Err(bad().into())
    }

    pub(super) async fn server(
        self: &Arc<Self>,
        stream: BoxStream,
    ) -> Result<Option<BoxStream>, TransportError> {
        let mut link = Link::new(stream)?;
        let version = if self.config.protocol_version == 0 {
            LATEST
        } else {
            self.config.protocol_version
        };
        let release = version_name(version).ok_or_else(bad)?;
        if legacy(&mut link, release).await? {
            return Ok(None);
        }
        let (id, hello) = link.reader.read().await?;
        if id != 0 {
            return Err(bad().into());
        }
        let mut fields = hello.as_slice();
        let advertised = varint(&mut fields)?;
        field(&mut fields)?;
        take(&mut fields, 2)?;
        let next = varint(&mut fields)?;
        if !fields.is_empty() {
            return Err(bad().into());
        }
        match next {
            1 => {
                status(&mut link, release, version).await?;
                return Ok(None);
            }
            3 => return reject(&mut link, "transfers_disabled").await,
            2 if advertised != version => {
                let key = if (advertised as i32) < 754 {
                    "outdated_client"
                } else {
                    "incompatible"
                };
                let reason = format!(
                    r#"{{"translate":"multiplayer.disconnect.{key}","with":["{release}"]}}"#
                );
                link.writer.send(0, &custom(&reason, &[])).await?;
                return Ok(None);
            }
            2 => {}
            _ => return Err(bad().into()),
        }
        let private = self
            .private
            .clone()
            .ok_or(InvalidMask("missing XMC RSA private key"))?;
        self.public
            .as_ref()
            .ok_or(InvalidMask("missing XMC RSA public key"))?;
        let (id, login) = link.reader.read().await?;
        if id != 0 {
            return Err(bad().into());
        }
        let mut fields = login.as_slice();
        let name = field(&mut fields)?;
        if name.len() > 16 || !name.iter().all(|b| b.is_ascii_graphic()) || fields.len() != 16 {
            return Err(bad().into());
        }
        let uuid: [u8; 16] = fields.try_into().map_err(|_| bad())?;
        let selected = self
            .config
            .profiles
            .iter()
            .find(|p| p.username.as_bytes() == name && p.uuid.as_slice() == uuid);
        let mut token = [0; 4];
        fill_random(&mut token)?;
        let mut request = vec![0];
        put(&self.config.rsa_public_key, &mut request);
        put(&token, &mut request);
        request.push(1);
        link.writer.send(1, &request).await?;
        let (id, body) = link.reader.read().await?;
        if id != 1 {
            return Err(bad().into());
        }
        let (secret, challenge) =
            tokio::task::spawn_blocking(move || decrypt(&private, &body)).await??;
        if challenge.len() < 4 || !bool::from(challenge[..4].ct_eq(&token)) {
            let reason = r#"{"translate":"disconnect.genericReason","with":["Internal Exception: java.lang.IllegalStateException: Protocol error"]}"#;
            link.writer.send(0, &custom(reason, &[])).await?;
            return Ok(None);
        }
        link.enable(&secret);
        let profile = if self.yggdrasil.is_some() {
            if challenge.len() != 4 {
                let reason = r#"{"translate":"disconnect.genericReason","with":["Internal Exception: java.lang.IllegalStateException: Protocol error"]}"#;
                link.writer.send(0, &custom(reason, &[])).await?;
                return Ok(None);
            }
            let username = std::str::from_utf8(name).map_err(|_| bad())?;
            let server_id =
                yggdrasil::minecraft_server_id(&[], secret.as_slice(), &self.config.rsa_public_key);
            let verifier = self
                .yggdrasil_verifier
                .as_ref()
                .ok_or(InvalidMask("invalid XMC Yggdrasil configuration"))?;
            let profile = match yggdrasil::verify_login(verifier, username, uuid, &server_id).await
            {
                Ok(profile) => profile,
                Err(error) => {
                    let key = if error.is_verification_rejection() {
                        "unverified_username"
                    } else {
                        "authservers_down"
                    };
                    return reject(&mut link, key).await;
                }
            };
            if !self.yggdrasil_allow.is_empty() && !self.yggdrasil_allow.contains_key(&profile.uuid)
            {
                tracing::info!(
                    "XMC: player {} ({}) passed Yggdrasil login but is not in the allow list",
                    profile.username,
                    yggdrasil::format_minecraft_uuid(profile.uuid)
                );
                return reject(&mut link, "not_whitelisted").await;
            }
            profile
        } else {
            if !bool::from(challenge[4..].ct_eq(self.config.password.as_bytes())) {
                return reject(&mut link, "unverified_username").await;
            }
            let Some(selected) = selected else {
                return reject(&mut link, "not_whitelisted").await;
            };
            yggdrasil::LoginProfile {
                username: selected.username.clone(),
                uuid: selected.uuid.as_slice().try_into().map_err(|_| bad())?,
                properties: vec![yggdrasil::LoginProperty {
                    name: "textures".into(),
                    value: selected.textures_value.clone(),
                    signature: selected.textures_signature.clone(),
                    signed: true,
                }],
            }
        };
        link.writer.send(2, &finished(&profile, version)?).await?;
        let (id, ack) = link.reader.read().await?;
        if id != 3 || !ack.is_empty() {
            return Err(bad().into());
        }
        Ok(Some(stream::start(link, self.clone(), false).await?))
    }
}

type LoginSecrets = (Zeroizing<[u8; 16]>, Zeroizing<Vec<u8>>);

fn decrypt(key: &PrivateKey, body: &[u8]) -> io::Result<LoginSecrets> {
    let mut fields = body;
    let encrypted = field(&mut fields)?;
    let challenge = field(&mut fields)?;
    if !fields.is_empty() {
        return Err(bad());
    }
    // RustCrypto >=0.10 implements implicit rejection for PKCS#1 v1.5.
    // As in Go, use a random AES key on malformed or wrong-length secret;
    // never report secret decryption errors to the other side.
    let open = |p: &[u8]| key.decrypt_blinded(&mut getrandom::SysRng, Pkcs1v15Encrypt, p);
    let token = Zeroizing::new(open(challenge).unwrap_or_default());
    let mut secret = Zeroizing::new([0; 16]);
    fill_random(&mut *secret)?;
    if let Ok(plain) = open(encrypted).map(Zeroizing::new)
        && plain.len() == 16
    {
        secret.copy_from_slice(&plain);
    }
    Ok((secret, token))
}

fn rejected() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "XMC authentication rejected",
    )
}

async fn reject(link: &mut Link, key: &str) -> Result<Option<BoxStream>, TransportError> {
    let reason = format!(r#"{{"translate":"multiplayer.disconnect.{key}"}}"#);
    link.writer.send(0, &custom(&reason, &[])).await?;
    Ok(None)
}

fn intention(version: u32, host: &str, port: u16, next: u8) -> Vec<u8> {
    let mut hello = Vec::new();
    put_varint(version, &mut hello);
    put(host.as_bytes(), &mut hello);
    hello.extend_from_slice(&port.to_be_bytes());
    hello.push(next);
    hello
}

fn finished(p: &yggdrasil::LoginProfile, version: u32) -> io::Result<Vec<u8>> {
    static SESSION: OnceLock<[u8; 16]> = OnceLock::new();
    let mut login = Vec::new();
    login.extend_from_slice(&p.uuid);
    put(p.username.as_bytes(), &mut login);
    put_varint(
        u32::try_from(p.properties.len()).map_err(|_| bad())?,
        &mut login,
    );
    for property in &p.properties {
        put(property.name.as_bytes(), &mut login);
        put(property.value.as_bytes(), &mut login);
        login.push(u8::from(property.signed));
        if property.signed {
            put(property.signature.as_bytes(), &mut login);
        }
    }
    if version >= 776 {
        let mut id = [0; 16];
        if SESSION.get().is_none() {
            fill_random(&mut id)?;
            let _ = SESSION.set(id);
        }
        login.extend_from_slice(SESSION.get().ok_or_else(bad)?);
    }
    Ok(login)
}

fn verify_profile(p: &XmcProfile, mut input: &[u8], version: u32) -> io::Result<()> {
    if take(&mut input, 16)? != p.uuid || field(&mut input)? != p.username.as_bytes() {
        return Err(rejected());
    }
    let count = varint(&mut input)?;
    if count > 16 {
        return Err(bad());
    }
    let mut found = false;
    for _ in 0..count {
        let name = field(&mut input)?;
        let value = field(&mut input)?;
        let sig = match take(&mut input, 1)? {
            [0] => &[][..],
            [1] => field(&mut input)?,
            _ => return Err(bad()),
        };
        if name == b"textures" {
            if found
                || value != p.textures_value.as_bytes()
                || sig != p.textures_signature.as_bytes()
            {
                return Err(rejected());
            }
            found = true;
        }
    }
    if version >= 776 {
        take(&mut input, 16)?;
    }
    if !found || !input.is_empty() {
        return Err(rejected());
    }
    Ok(())
}

fn parse_login_finished(input: &mut &[u8], version: u32) -> io::Result<yggdrasil::LoginProfile> {
    let uuid: [u8; 16] = take(input, 16)?.try_into().map_err(|_| bad())?;
    let username = std::str::from_utf8(field(input)?)
        .map_err(|_| bad())?
        .to_owned();
    let count = varint(input)?;
    if count > 16 {
        return Err(bad());
    }
    let mut properties = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let name = std::str::from_utf8(field(input)?)
            .map_err(|_| bad())?
            .to_owned();
        let value = std::str::from_utf8(field(input)?)
            .map_err(|_| bad())?
            .to_owned();
        let signed = match take(input, 1)? {
            [0] => false,
            [1] => true,
            _ => return Err(bad()),
        };
        let signature = if signed {
            std::str::from_utf8(field(input)?)
                .map_err(|_| bad())?
                .to_owned()
        } else {
            String::new()
        };
        properties.push(yggdrasil::LoginProperty {
            name,
            value,
            signature,
            signed,
        });
    }
    if version >= 776 {
        take(input, 16)?;
    }
    Ok(yggdrasil::LoginProfile {
        username,
        uuid,
        properties,
    })
}

async fn status(link: &mut Link, release: &str, version: u32) -> io::Result<()> {
    let (mut id, mut data) = link.reader.read().await?;
    if id == 0 && data.is_empty() {
        let json = format!(
            r#"{{"description":"A Minecraft Server","players":{{"max":20,"online":0}},"version":{{"name":"{release}","protocol":{version}}},"enforcesSecureChat":true}}"#
        );
        link.writer.send(0, &custom(&json, &[])).await?;
        match link.reader.read().await {
            Ok(packet) => (id, data) = packet,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
    }
    if id != 1 || data.len() != 8 {
        return Err(bad());
    }
    link.writer.send(1, &data).await
}

fn ping_host(buf: &[u8]) -> bool {
    let Some(payload) =
        buf.strip_prefix(b"\xfa\x00\x0b\x00M\x00C\x00|\x00P\x00i\x00n\x00g\x00H\x00o\x00s\x00t")
    else {
        return false;
    };
    let [hi, lo, 73..=255, chars_hi, chars_lo, body @ ..] = payload else {
        return false;
    };
    let n = usize::from(u16::from_be_bytes([*hi, *lo]));
    let chars = usize::from(u16::from_be_bytes([*chars_hi, *chars_lo]));
    n == payload.len() - 2 && matches!(body.get(2 * chars..), Some([0, 0, _, _]))
}

async fn legacy(link: &mut Link, release: &str) -> io::Result<bool> {
    let buf = link.reader.io.fill_buf().await?;
    let response = match buf {
        [0xfe] => "A Minecraft Server§0§20".to_owned(),
        [0xfe, 1, payload @ ..] if payload.is_empty() || ping_host(payload) => {
            format!("§1\x00127\x00{release}\x00A Minecraft Server\x000\x0020")
        }
        _ => return Ok(false),
    };
    link.writer.io.write_u8(0xff).await?;
    link.writer
        .io
        .write_u16(response.encode_utf16().count() as u16)
        .await?;
    for ch in response.encode_utf16() {
        link.writer.io.write_u16(ch).await?;
    }
    link.writer.io.flush().await?;
    Ok(true)
}

type ProbeCache = Mutex<HashMap<SocketAddr, (Instant, u32)>>;
static CACHE: LazyLock<ProbeCache> = LazyLock::new(Mutex::default);

async fn detect(addr: SocketAddr, host: &str) -> Result<u32, TransportError> {
    if let Some(&(time, version)) = CACHE.lock().unwrap_or_else(|e| e.into_inner()).get(&addr)
        && time.elapsed() < Duration::from_secs(600)
    {
        return Ok(version);
    }
    let probe = async {
        let mut wire = Wire::new(TcpStream::connect(addr).await?);
        wire.send(0, &intention(LATEST, host, addr.port(), 1))
            .await?;
        wire.send(0, &[]).await?;
        let (id, data) = wire.read().await?;
        if id != 0 {
            return Err(bad());
        }
        let status: serde_json::Value = serde_json::from_slice(field(&mut data.as_slice())?)?;
        status["version"]["protocol"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .filter(|v| *v != 0)
            .ok_or_else(bad)
    };
    let Ok(Ok(version)) = timeout(Duration::from_secs(5), probe).await else {
        return Ok(LATEST);
    };
    if version_name(version).is_none() {
        return Err(InvalidMask("peer reported unsupported XMC version"));
    }
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if cache.len() >= 256 {
        cache.clear();
    }
    cache.insert(addr, (Instant::now(), version));
    Ok(version)
}
