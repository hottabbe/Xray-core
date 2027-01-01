//! RFC 8446 §§4.1.4, 4.4.1. ClientHello1 is the already signed message.
//! Never sign the second hello again, regenerate GREASE or reshuffle fields.
use ring::digest;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use xrustcore_utls::{ClientHello, ClientKeys, parse_client_hello};

use crate::{
    CipherSuite, Error, Result,
    crypto::Handshake,
    handshake::Flight,
    messages::{self, HRR, INVALID, SERVER_HELLO, contains, extension, put16, vector},
    record::{DUMMY_CCS, plain_handshake},
};

pub(crate) fn transcript_prefix(suite: CipherSuite, first: &[u8], hrr: &[u8]) -> Result<Vec<u8>> {
    let hash = digest::digest(suite.hash(), first);
    let mut prefix = messages::message(254, hash.as_ref())?;
    prefix.extend_from_slice(hrr);
    Ok(prefix)
}

fn transcript(suite: CipherSuite, first: &[u8], hrr: &[u8], second: &[u8]) -> Result<Vec<u8>> {
    let mut prefix = transcript_prefix(suite, first, hrr)?;
    prefix.extend_from_slice(second);
    Ok(prefix)
}

fn second_hello(
    first: &ClientHello<'_>,
    share: Option<(u16, &[u8])>,
    cookie: Option<&[u8]>,
) -> Result<Vec<u8>> {
    // The supported profiles never send PSK binders, early data or an
    // initial cookie. Editing such an offer would invalidate its binders.
    if first.extension(51).is_none() || [41, 42, 44].iter().any(|&id| first.extension(id).is_some())
    {
        return Err(INVALID);
    }
    let mut exts = Vec::new();
    let mut original_len = 2;
    // uTLS inserts a new cookie at a random position before the last
    // two extensions. The order of all other extensions is preserved.
    let cookie_at = if cookie.is_some() {
        let mut random = [0; 2];
        getrandom::fill(&mut random).map_err(|_| xrustcore_utls::Error::Entropy)?;
        usize::from(u16::from_be_bytes(random)) % first.extensions.len().saturating_sub(2).max(1)
    } else {
        usize::MAX
    };
    for (i, &(id, bytes)) in first.extensions.iter().enumerate() {
        if i == cookie_at
            && let Some(data) = cookie
        {
            extension(&mut exts, 44, data)?;
        }
        original_len += bytes.len() + 4;
        if id == 51
            && let Some((group, public)) = share
        {
            let mut key = group.to_be_bytes().to_vec();
            put16(&mut key, public)?;
            let mut list = Vec::new();
            put16(&mut list, &key)?;
            extension(&mut exts, id, &list)?;
        } else {
            extension(&mut exts, id, bytes)?;
        }
    }
    let mut body = first.raw[4..first.raw.len() - original_len].to_vec();
    put16(&mut body, &exts)?;
    messages::message(1, &body)
}

pub(crate) struct Parameters<'a> {
    suite: CipherSuite,
    selected: Option<u16>,
    cookie: Option<&'a [u8]>,
}

pub(crate) fn parameters<'a>(first: &ClientHello<'_>, hrr: &'a [u8]) -> Result<Parameters<'a>> {
    let (suite, mut r) = messages::server_prefix(&hrr[4..], first, true)?;
    let mut version = false;
    let mut selected = None;
    let mut cookie = None;
    for (id, data) in r.extensions()? {
        match id {
            43 if data == [3, 4] => version = true,
            44 => {
                vector(data)?;
                cookie = Some(data);
            }
            51 => {
                let group = u16::from_be_bytes(data.try_into().map_err(|_| INVALID)?);
                let groups = vector(first.extension(10).ok_or(INVALID)?)?;
                if first.key_share(group).is_some() || !contains(groups, group) {
                    return Err(Error::Protocol("invalid HelloRetryRequest group"));
                }
                selected = Some(group);
            }
            _ => return Err(INVALID),
        }
    }
    if !version || (selected.is_none() && cookie.is_none()) {
        return Err(INVALID);
    }
    Ok(Parameters {
        suite,
        selected,
        cookie,
    })
}

fn change(
    first: &ClientHello<'_>,
    hrr: &[u8],
    keys: ClientKeys,
) -> Result<(CipherSuite, Vec<u8>, ClientKeys)> {
    let Parameters {
        suite,
        selected,
        cookie,
    } = parameters(first, hrr)?;
    let (second, keys) = if let Some(group) = selected {
        let (keys, public) = ClientKeys::retry(group)?;
        (second_hello(first, Some((group, &public)), cookie)?, keys)
    } else {
        (second_hello(first, None, cookie)?, keys)
    };
    Ok((suite, second, keys))
}

pub(crate) struct Established {
    pub hs: Handshake,
    pub suite: CipherSuite,
    pub group: u16,
    pub proof_sh: Vec<u8>,
    pub second: Option<Vec<u8>>,
}

pub(crate) async fn client<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    first: &ClientHello<'_>,
    keys: ClientKeys,
    sh: Vec<u8>,
) -> Result<Established> {
    let (suite, group, hs, second) = if sh.get(6..38) == Some(&HRR) {
        let (selected, second, keys) = change(first, &sh, keys)?;
        let hello = parse_client_hello(&second)?;
        let prefix = transcript(selected, first.raw, &sh, &second)?;
        io.write_all(DUMMY_CCS).await?;
        io.write_all(&plain_handshake(&second)?).await?;
        io.flush().await?;
        let last = Flight::default().read(io, None, SERVER_HELLO).await?;
        let (suite, group, response) = messages::parse_server_hello(&last[4..], &hello)?;
        if suite != selected {
            return Err(Error::Protocol(
                "cipher suite changed after HelloRetryRequest",
            ));
        }
        let shared = keys.complete(group, response)?;
        (
            suite,
            group,
            Handshake::new(suite, &shared, &prefix, &last)?,
            Some(second),
        )
    } else {
        let (suite, group, response) = messages::parse_server_hello(&sh[4..], first)?;
        let shared = keys.complete(group, response)?;
        (
            suite,
            group,
            Handshake::new(suite, &shared, first.raw, &sh)?,
            None,
        )
    };
    Ok(Established {
        hs,
        suite,
        group,
        proof_sh: sh,
        second,
    })
}

pub(crate) struct Retried {
    pub prefix: Vec<u8>,
    pub key: Vec<u8>,
    pub second: Vec<u8>,
    pub hrr: Vec<u8>,
}

/// Admission uses the sealed SID from CH1. uTLS updates Hello.Raw to CH2
/// before VerifyPeerCertificate but its public ServerHello still holds
/// the first message (HRR). The TLS transcript separately binds the final SH.
pub(crate) async fn server<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    first: &ClientHello<'_>,
    suite: CipherSuite,
    group: u16,
) -> Result<Retried> {
    let hrr = messages::server_hello(first, suite, group, &[])?;
    io.write_all(&plain_handshake(&hrr)?).await?;
    io.write_all(DUMMY_CCS).await?;
    io.flush().await?;
    let second = Flight::default().read(io, None, 1).await?;
    let hello = parse_client_hello(&second)?;
    let key = hello.key_share(group).ok_or(INVALID)?;
    if second != second_hello(first, Some((group, key)), None)? {
        return Err(Error::Protocol("inconsistent second ClientHello"));
    }
    Ok(Retried {
        prefix: transcript(suite, first.raw, &hrr, &second)?,
        key: key.to_vec(),
        second,
        hrr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrustcore_utls::{ClientHelloParams, ClientHelloSpec, P256, X25519, build_with_ticket};

    #[test]
    fn cookie_preserves_signed_fields_and_rejects_bad_retry() {
        let spec = ClientHelloSpec::Chrome155;
        let p = ClientHelloParams::new(spec, "browser.test").unwrap();
        let raw = build_with_ticket(spec, &p, &[]).unwrap();
        let hello = parse_client_hello(&raw).unwrap();
        let suite = CipherSuite::Aes128GcmSha256;
        let retry = |group| messages::server_hello(&hello, suite, group, &[]).unwrap();
        let change_hello = |data: &[u8]| change(&hello, data, ClientKeys::generate(spec).unwrap());
        for group in [X25519, 0xffff] {
            assert!(change_hello(&retry(group)).is_err());
        }
        let mut hrr = retry(P256);
        assert!(messages::parse_server_hello(&hrr[4..], &hello).is_err());
        let n = hrr.len();
        hrr[n - 6..].copy_from_slice(&[0, 44, 0, 2, 0, 0]); // empty cookie
        assert!(change_hello(&hrr).is_err());
        hrr[n - 6..].copy_from_slice(&[0, 51, 0, 2, 0, 23]);
        let mut extensions = Vec::new();
        extension(&mut extensions, 43, &[3, 4]).unwrap();
        for select in [false, true] {
            let mut list = extensions.clone();
            if select {
                extension(&mut list, 51, &P256.to_be_bytes()).unwrap();
            }
            extension(&mut list, 44, &[0, 2, 7, 9]).unwrap();
            let mut body = hrr[4..n - 14].to_vec();
            put16(&mut body, &list).unwrap();
            let (_, second, _) =
                change_hello(&messages::message(SERVER_HELLO, &body).unwrap()).unwrap();
            let next = parse_client_hello(&second).unwrap();
            assert_eq!(hello.session_id, next.session_id);
            assert_eq!(hello.random, next.random);
            assert_eq!(next.extension(44), Some([0, 2, 7, 9].as_slice()));
            assert_eq!(next.key_share(P256).is_some(), select);
            for &(id, data) in &hello.extensions {
                if id != 51 || !select {
                    assert_eq!(next.extension(id), Some(data));
                }
            }
        }
    }
}
