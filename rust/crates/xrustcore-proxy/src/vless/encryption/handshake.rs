use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use super::{
    CipherSuite, EncryptedStream, EncryptionConfig, EncryptionError, Mode, Result, Timing,
    config::{Fragments, Padding},
    crypto::{Aead, MAX_NONCE, SEALED_LENGTH, Secret, TAG, between, random},
    exchange::{self, ANSWER, Ephemeral, OFFER, Private, Public, Relays, unite},
    stream::{Direction, FirstRead, Traffic, header_len},
    tickets::{ClientCache, TicketStore},
};
use EncryptionError::{Config, Invalid};

const TICKET: usize = 16 + TAG;
const RESPONSE: usize = ANSWER + TAG + TICKET + SEALED_LENGTH;

struct Flight {
    wire: Vec<u8>,
    fragments: Option<Fragments>,
}

impl Flight {
    fn resumed(wire: Vec<u8>) -> Self {
        Self {
            wire,
            fragments: None,
        }
    }

    fn padded(mut wire: Vec<u8>, aead: &mut Aead, padding: &Padding) -> Result<Self> {
        let mut fragments = padding.sample()?;
        fragments.lengths[0] += wire.len();
        let len = fragments.total - SEALED_LENGTH;
        aead.append_length(&mut wire, len)?;
        let at = wire.len();
        wire.resize(at + len, 0);
        aead.seal(&mut wire[at..], &[], None)?;
        Ok(Self {
            wire,
            fragments: Some(fragments),
        })
    }

    async fn send(self, io: &mut (impl AsyncWrite + Unpin)) -> Result<()> {
        let fragments = self.fragments.ok_or(Invalid("missing hello fragments"))?;
        let mut rest = self.wire.as_slice();
        for (i, len) in fragments.lengths.into_iter().enumerate() {
            let (part, tail) = rest.split_at(len);
            rest = tail;
            if !part.is_empty() {
                io.write_all(part).await?;
                io.flush().await?;
            }
            if let Some(gap) = fragments.gaps.get(i)
                && !gap.is_zero()
            {
                tokio::time::sleep(*gap).await;
            }
        }
        Ok(())
    }
}

/// Reusable client endpoint. The ticket cache is scoped to these relay keys.
pub struct Client {
    relays: Relays<Public>,
    padding: Padding,
    suite: CipherSuite,
    cache: Option<ClientCache>,
}

impl Client {
    pub fn new(config: EncryptionConfig) -> Result<Self> {
        let cache = match config.timing {
            Timing::ZeroRtt => Some(ClientCache::default()),
            Timing::OneRtt => None,
            Timing::Server { .. } => return Err(Config("expected client encryption keys")),
        };
        Ok(Self {
            relays: Relays::client(config.mode, &config.keys)?,
            padding: config.padding,
            suite: CipherSuite::default(),
            cache,
        })
    }

    /// Override hardware-based selection. The server accepts either suite.
    pub fn with_cipher_suite(mut self, suite: CipherSuite) -> Self {
        self.suite = suite;
        self
    }

    /// Encode a complete first flight for a caller managing framing itself.
    /// Send these bytes exactly once. On resumption they are the prefix of
    /// the first application write; use `handshake` for actual early data.
    pub fn encode_hello(&self) -> Result<(Vec<u8>, ClientHandshake)> {
        let (flight, pending) = self.start()?;
        Ok((flight.wire, ClientHandshake(pending)))
    }

    /// Complete a 1-RTT handshake, including authenticating all server padding.
    /// This drains even a very small transport window before the first write.
    /// A resumed stream returns immediately and sends the ticket with the
    /// first non-empty write, as in Go.
    pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: S,
    ) -> Result<EncryptedStream<S>> {
        let mut stream = self.handshake_early(io).await?;
        stream.finish_padding().await?;
        Ok(stream)
    }

    /// Go ClientInstance timing: allow uplink after the authenticated server
    /// padding length. The first read verifies the remaining padding. Drive
    /// reads concurrently with large uploads on flow-controlled transports.
    pub async fn handshake_early<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut io: S,
    ) -> Result<EncryptedStream<S>> {
        let (flight, pending) = self.start()?;
        match pending {
            Pending::Resume(traffic) => Ok(EncryptedStream::new(io, *traffic, flight.wire)),
            Pending::Full(exchange) => {
                flight.send(&mut io).await?;
                let mut response = [0; RESPONSE];
                io.read_exact(&mut response).await?;
                let traffic = exchange.finish(&mut response)?;
                Ok(EncryptedStream::new(io, traffic, Vec::new()))
            }
        }
    }

    fn start(&self) -> Result<(Flight, Pending)> {
        let iv = *random::<16>()?;
        let mut wire = Vec::with_capacity(16 + self.relays.length + SEALED_LENGTH + TICKET);
        wire.extend_from_slice(&iv);
        let nfs = self.relays.encode(&iv, &mut wire)?;
        let mut aead = Aead::new(self.suite, &iv, &*nfs);
        let mode = self.relays.mode;
        if let Some(resume) = self.cache.as_ref().and_then(ClientCache::current) {
            aead.append_length(&mut wire, TICKET)?;
            let start = wire.len();
            aead.append(&mut wire, &*resume.ticket.id, None)?;
            let key = unite(&resume.ticket.pfs, &nfs);
            let upload = Aead::new(self.suite, &wire[start..], &*key);
            let traffic = Traffic {
                tx: Direction::new(upload, mode, &key, &iv),
                rx: FirstRead::ServerRandom(resume),
                key,
                resumed: true,
            };
            return Ok((Flight::resumed(wire), Pending::Resume(Box::new(traffic))));
        }
        let ephemeral = Ephemeral::generate()?;
        aead.append_length(&mut wire, OFFER + TAG)?;
        aead.append(&mut wire, &ephemeral.offer, None)?;
        let flight = Flight::padded(wire, &mut aead, &self.padding)?;
        let exchange = ClientExchange {
            iv,
            nfs,
            aead,
            mode,
            ephemeral,
            cache: self.cache.clone(),
        };
        Ok((flight, Pending::Full(Box::new(exchange))))
    }
}

enum Pending {
    Full(Box<ClientExchange>),
    Resume(Box<Traffic>),
}

/// Single-use state returned by [`Client::encode_hello`].
pub struct ClientHandshake(Pending);

impl ClientHandshake {
    /// Verify a complete server flight (including padding, or just the 16-byte
    /// server random for resumption). `io` starts at the first record.
    pub fn decode_response<S>(self, response: &[u8], io: S) -> Result<EncryptedStream<S>> {
        let (traffic, prefix) = match self.0 {
            Pending::Resume(traffic) => (*traffic, response),
            Pending::Full(exchange) => {
                let (head, pad) = response
                    .split_first_chunk::<RESPONSE>()
                    .ok_or(Invalid("short server hello"))?;
                let mut header = *head;
                (exchange.finish(&mut header)?, pad)
            }
        };
        let mut stream = EncryptedStream::new(io, traffic, Vec::new());
        stream.consume_prefix(prefix)?;
        Ok(stream)
    }
}

struct ClientExchange {
    iv: [u8; 16],
    nfs: Secret<32>,
    aead: Aead,
    mode: Mode,
    ephemeral: Ephemeral,
    cache: Option<ClientCache>,
}

impl ClientExchange {
    fn finish(mut self, response: &mut [u8; RESPONSE]) -> Result<Traffic> {
        let (answer, tail) = response.split_at_mut(ANSWER + TAG);
        let answer = self.aead.open(answer, &[], Some(MAX_NONCE))?;
        let (pfs, offer) = self.ephemeral.finish(answer)?;
        let key = unite(&pfs, &self.nfs);
        let suite = self.aead.suite();
        let upload = Aead::new(suite, &offer, &*key);
        let mut download = Aead::new(suite, answer, &*key);
        let (ticket, length) = tail.split_at_mut(TICKET);
        let id = Zeroizing::new(
            download
                .open(ticket, &[], None)?
                .try_into()
                .map_err(|_| Invalid("ticket"))?,
        );
        let len = padding_length(&mut download, length)?;
        let rx = Direction::new(download, self.mode, &key, &id);
        if let Some(cache) = self.cache {
            cache.save(id, pfs);
        }
        Ok(Traffic {
            tx: Direction::new(upload, self.mode, &key, &self.iv),
            rx: FirstRead::Padding(rx, len),
            key,
            resumed: false,
        })
    }
}

fn padding_length(aead: &mut Aead, wire: &mut [u8]) -> Result<usize> {
    let length = aead.open_length(wire)?;
    if length < TAG {
        return Err(Invalid("short padding"));
    }
    Ok(length)
}

async fn read_padding(io: &mut (impl AsyncRead + Unpin), mut aead: Aead) -> Result<()> {
    let mut length = [0; SEALED_LENGTH];
    io.read_exact(&mut length).await?;
    let mut wire = vec![0; padding_length(&mut aead, &mut length)?];
    io.read_exact(&mut wire).await?;
    aead.open(&mut wire, &[], None)?;
    Ok(())
}

/// Reusable inbound endpoint. Share this instance across all connections
/// accepting the same tickets; dropping it clears sessions and replay history.
pub struct Server {
    relays: Relays<Private>,
    padding: Padding,
    tickets: TicketStore,
}

struct Envelope {
    iv: [u8; 16],
    nfs: Secret<32>,
    aead: Aead,
    length: usize,
}

struct Reply {
    flight: Flight,
    verify: Option<Aead>,
    traffic: Traffic,
}

impl Server {
    pub fn new(config: EncryptionConfig) -> Result<Self> {
        let Timing::Server { from, to } = config.timing else {
            return Err(Config("expected server decryption keys"));
        };
        if from < 0 || to < 0 {
            return Err(Config("negative ticket seconds"));
        }
        Ok(Self {
            relays: Relays::server(config.mode, &config.keys)?,
            padding: config.padding,
            tickets: TicketStore::new(from as u64, to as u64),
        })
    }

    /// Verify an entire client flight and encode the entire reply. `io` must
    /// start at the first record, and the reply must precede all record writes.
    pub fn decode_hello<S>(&self, hello: &[u8], io: S) -> Result<(Vec<u8>, EncryptedStream<S>)> {
        let (prefix, rest) = hello
            .split_at_checked(self.prefix_len())
            .ok_or(Invalid("short client hello"))?;
        let envelope = self.envelope(&mut prefix.to_vec())?;
        let (body, tail) = rest
            .split_at_checked(envelope.length)
            .ok_or(Invalid("short client exchange"))?;
        let reply = self.reply(envelope, &mut body.to_vec())?;
        if let Some(mut aead) = reply.verify {
            let (length, pad) = tail
                .split_first_chunk::<SEALED_LENGTH>()
                .ok_or(Invalid("missing padding"))?;
            let mut field = *length;
            if padding_length(&mut aead, &mut field)? != pad.len() {
                return Err(Invalid("padding length"));
            }
            aead.open(&mut pad.to_vec(), &[], None)?;
        } else if !tail.is_empty() {
            return Err(Invalid("trailing bytes after ticket"));
        }
        Ok((
            reply.flight.wire,
            EncryptedStream::new(io, reply.traffic, Vec::new()),
        ))
    }

    /// Authenticate a client connection, with AES-first cipher detection.
    pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut io: S,
    ) -> Result<EncryptedStream<S>> {
        let mut prefix = vec![0; self.prefix_len()];
        io.read_exact(&mut prefix).await?;
        let envelope = self.envelope(&mut prefix)?;
        let mut body = vec![0; envelope.length];
        io.read_exact(&mut body).await?;
        let reply = match self.reply(envelope, &mut body) {
            Err(EncryptionError::ExpiredTicket) => {
                reject_ticket(&mut io).await?;
                return Err(EncryptionError::ExpiredTicket);
            }
            result => result?,
        };
        if let Some(verify) = reply.verify {
            // Go starts its reply before reading the client padding. Drain that
            // padding concurrently to also support tiny duplex/transport windows.
            let (mut reader, mut writer) = tokio::io::split(&mut io);
            tokio::try_join!(
                reply.flight.send(&mut writer),
                read_padding(&mut reader, verify)
            )?;
            Ok(EncryptedStream::new(io, reply.traffic, Vec::new()))
        } else {
            Ok(EncryptedStream::new(io, reply.traffic, reply.flight.wire))
        }
    }

    fn prefix_len(&self) -> usize {
        16 + self.relays.length + SEALED_LENGTH
    }

    fn envelope(&self, prefix: &mut [u8]) -> Result<Envelope> {
        let (iv, tail) = prefix.split_first_chunk_mut::<16>().ok_or(Invalid("IV"))?;
        let (relays, encrypted) = tail
            .split_last_chunk_mut::<SEALED_LENGTH>()
            .ok_or(Invalid("length"))?;
        let nfs = self.relays.decode(iv, relays)?;
        for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
            let mut aead = Aead::new(suite, iv, &*nfs);
            let mut field = *encrypted;
            if let Ok(length) = aead.open_length(&mut field) {
                if length == TICKET {
                    if !self.tickets.enabled() {
                        return Err(Invalid("0-RTT is disabled"));
                    }
                } else if length < OFFER + TAG {
                    return Err(Invalid("short PFS exchange"));
                }
                return Ok(Envelope {
                    iv: *iv,
                    nfs,
                    aead,
                    length,
                });
            }
        }
        Err(EncryptionError::Authentication)
    }

    fn reply(&self, envelope: Envelope, body: &mut [u8]) -> Result<Reply> {
        let Envelope {
            iv,
            nfs,
            mut aead,
            length,
        } = envelope;
        let mode = self.relays.mode;
        let suite = aead.suite();
        if body.len() != length {
            return Err(Invalid("client exchange length"));
        }
        if length == TICKET {
            // The context for uplink is the *ciphertext* of the ticket, tag included.
            let context: [u8; TICKET] = (&*body).try_into().map_err(|_| Invalid("ticket"))?;
            let ticket = aead.open(body, &[], None)?;
            let pfs = self
                .tickets
                .resume((&*ticket).try_into().map_err(|_| Invalid("ticket"))?, &nfs)?;
            let key = unite(&pfs, &nfs);
            let random = random::<16>()?;
            let download = Aead::new(suite, &*random, &*key);
            let upload = Aead::new(suite, &context, &*key);
            return Ok(Reply {
                flight: Flight::resumed(random.to_vec()),
                verify: None,
                traffic: Traffic {
                    tx: Direction::new(download, mode, &key, &random),
                    rx: FirstRead::Records(Direction::new(upload, mode, &key, &iv)),
                    key,
                    resumed: true,
                },
            });
        }

        // Go permits extra future key shares after the first 1216 bytes.
        let offer = aead
            .open(body, &[], None)?
            .get(..OFFER)
            .ok_or(Invalid("short PFS offer"))?;
        let (pfs, answer) = exchange::answer(offer)?;
        let key = unite(&pfs, &nfs);
        let upload = Aead::new(suite, offer, &*key);
        let mut download = Aead::new(suite, &answer, &*key);
        let ticket = self.tickets.issue(pfs)?;
        let mut wire = Vec::with_capacity(RESPONSE);
        aead.append(&mut wire, &answer, Some(MAX_NONCE))?;
        download.append(&mut wire, &*ticket, None)?;
        Ok(Reply {
            flight: Flight::padded(wire, &mut download, &self.padding)?,
            verify: Some(aead),
            traffic: Traffic {
                tx: Direction::new(download, mode, &key, &ticket),
                rx: FirstRead::Records(Direction::new(upload, mode, &key, &iv)),
                key,
                resumed: false,
            },
        })
    }
}

async fn reject_ticket(io: &mut (impl AsyncWrite + Unpin)) -> Result<()> {
    let mut noise = vec![0; between(1279, 2279)? as usize];
    loop {
        getrandom::fill(&mut noise)?;
        if header_len(&noise[..5]).is_err() && header_len(&noise[16..21]).is_err() {
            break;
        }
    }
    io.write_all(&noise).await?;
    io.flush().await?;
    Ok(())
}
