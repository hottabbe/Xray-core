//! Observe the first TLS 1.3 flight of the authenticated client's Target.
//! Only the exact ClientHello records go upstream. Target ciphertext is
//! opaque: like xtls/reality, infer the flight layout from record lengths.

use std::{io, net::SocketAddr, range::Range, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    time::timeout,
};
use xrustcore_utls::ClientHello;

use crate::{
    CipherSuite, Error, RealityServerConfig, Result, X25519, X25519_MLKEM768, fallback,
    messages::{self, INVALID, SERVER_HELLO},
    record::{APP, CCS, HANDSHAKE, MAX_PLAIN, MIN_WIRE},
};

const READ_SIZE: usize = 17 * 1024;
const MAX_FLIGHT: usize = 64 * 1024;

#[derive(Clone, Copy)]
pub(crate) enum Layout {
    Combined(usize),
    Separate([usize; 4]),
}

pub(crate) struct Flight {
    pub suite: CipherSuite,
    pub group: u16,
    pub layout: Layout,
    pub ticket: Option<usize>,
    hello: Vec<u8>,
    share: Range<usize>,
}

impl Flight {
    /// Keep extension ordering, random, SID and every length exactly as sent.
    pub(crate) fn rewrite(mut self, data: &[u8]) -> Result<Vec<u8>> {
        let dst = self.hello.get_mut(self.share).ok_or(INVALID)?;
        if dst.len() != data.len() {
            return Err(Error::Protocol("wrong REALITY Target key share length"));
        }
        dst.copy_from_slice(data);
        Ok(self.hello)
    }
}

pub(crate) async fn mirror(
    config: &RealityServerConfig,
    addresses: Option<(SocketAddr, SocketAddr)>,
    wire: &[u8],
    offer: &ClientHello<'_>,
) -> Result<Flight> {
    // The listener's handshake budget can be shorter. No detached reader or
    // writer survives timeout, cancellation, a malformed flight or success.
    timeout(Duration::from_secs(10), async {
        let mut dest = fallback::dial(config, addresses).await?;
        dest.write_all(wire).await.map_err(Error::Dest)?;
        read(dest, offer).await
    })
    .await
    .map_err(|_| Error::Dest(io::ErrorKind::TimedOut.into()))?
}

async fn read(io: impl AsyncRead + Unpin, offer: &ClientHello<'_>) -> Result<Flight> {
    let mut io = BufReader::with_capacity(READ_SIZE, io);
    let mut remaining = MAX_FLIGHT;
    let mut hello = Vec::new();
    record(&mut io, HANDSHAKE, &mut hello, &mut remaining).await?;
    if hello.first() != Some(&SERVER_HELLO) || messages::size(&hello)? != hello.len() {
        return Err(Error::Protocol("invalid REALITY Target ServerHello"));
    }
    // A Target HRR has no server public key. Never send it to the client or
    // solicit a second ClientHello after authenticating the first one.
    let (suite, group, data) = messages::parse_server_hello(&hello[4..], offer)?;
    if !matches!((group, data.len()), (X25519, 32) | (X25519_MLKEM768, 1120))
        || !messages::contains(messages::offered_groups(offer)?, group)
    {
        return Err(Error::Protocol("invalid REALITY Target key share"));
    }
    let share = hello.subslice_range(data).ok_or(INVALID)?;

    let mut body = Vec::new();
    record(&mut io, CCS, &mut body, &mut remaining).await?;
    if body != [1] {
        return Err(Error::Protocol("invalid REALITY Target CCS"));
    }
    let first = record(&mut io, APP, &mut body, &mut remaining).await?;
    let (layout, ticket) = if first > 512 {
        // Go's handshakeBuf branch: EE through Finished share one record.
        (Layout::Combined(first), None)
    } else {
        let mut lengths = [first, 0, 0, 0];
        for n in &mut lengths[1..] {
            *n = record(&mut io, APP, &mut body, &mut remaining).await?;
        }
        // Only a ticket already started in the same read as Finished counts.
        // Waiting for one otherwise would deadlock against a normal server.
        let ticket = if io.buffer().is_empty() {
            None
        } else {
            let n = record(&mut io, APP, &mut body, &mut remaining).await?;
            // Go replaces a one-byte ticket marker and its inner type with
            // [application_data, 0], hiding it as empty application data.
            if n <= MIN_WIRE {
                return Err(Error::Protocol("short REALITY Target ticket"));
            }
            Some(n)
        };
        (Layout::Separate(lengths), ticket)
    };
    Ok(Flight {
        suite,
        group,
        layout,
        ticket,
        hello,
        share,
    })
}

/// Require complete records even where Go starts writing after the header.
/// The TLSInnerPlaintext bound is tighter than the Go 17 KiB scratch space.
async fn record(
    io: &mut (impl AsyncRead + Unpin),
    expected: u8,
    body: &mut Vec<u8>,
    remaining: &mut usize,
) -> Result<usize> {
    let mut header = [0; 5];
    io.read_exact(&mut header).await.map_err(Error::Dest)?;
    let [kind, 3, 3, hi, lo] = header else {
        return Err(Error::Protocol("invalid REALITY Target record version"));
    };
    let len = usize::from(u16::from_be_bytes([hi, lo]));
    let wire = header.len() + len;
    let valid = match kind {
        HANDSHAKE => (4..=MAX_PLAIN).contains(&len),
        CCS => len == 1,
        APP => (MIN_WIRE..=MIN_WIRE + MAX_PLAIN).contains(&wire),
        _ => false,
    };
    if kind != expected || !valid || wire > *remaining {
        return Err(Error::Protocol("invalid REALITY Target record"));
    }
    *remaining -= wire;
    body.resize(len, 0);
    io.read_exact(body).await.map_err(Error::Dest)?;
    Ok(wire)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{P256, record::plain_handshake};

    #[tokio::test]
    async fn reject_retry_and_invalid_selections_before_waiting_for_ccs() {
        let raw = include_bytes!("../../xrustcore-utls/tests/go/chrome155.bin");
        let mut offer = xrustcore_utls::parse_client_hello(raw).unwrap();
        let suite = CipherSuite::Aes128GcmSha256;
        let hello = |group, len| {
            let sh = messages::server_hello(&offer, suite, group, &vec![1; len]).unwrap();
            plain_handshake(&sh).unwrap()
        };
        assert!(matches!(
            read(hello(P256, 0).as_slice(), &offer).await,
            Err(Error::Protocol("unexpected HelloRetryRequest"))
        ));
        for bytes in [hello(X25519, 31), hello(X25519_MLKEM768, 1119)] {
            assert!(matches!(
                read(bytes.as_slice(), &offer).await,
                Err(Error::Protocol("invalid REALITY Target key share"))
            ));
        }
        let bytes = hello(X25519, 32);
        offer.key_shares.retain(|share| share.group != X25519);
        assert!(matches!(
            read(bytes.as_slice(), &offer).await,
            Err(Error::Protocol("unoffered key share"))
        ));
        offer.cipher_suites = &[0x13, 2];
        assert!(matches!(
            read(bytes.as_slice(), &offer).await,
            Err(Error::Protocol("invalid server cipher suite"))
        ));
    }
}
