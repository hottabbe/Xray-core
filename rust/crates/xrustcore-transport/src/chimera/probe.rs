//! `true` means an authenticated path showed a silent per-socket cutoff,
//! **not** that the probe was healthy. An ordinary complete 64 KiB response
//! is negative. The two requests never use a pooled socket or start MAX.

use std::{sync::LazyLock, time::Duration};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use tokio::time::timeout;
use xrustcore_session::CancellationToken;

use super::{ClientPlan, connection::Outgoing};
use crate::TransportError;

pub const SIZE: usize = 64 * 1024;
pub const TIMEOUT: Duration = Duration::from_secs(7);
static PATTERN: LazyLock<Bytes> =
    LazyLock::new(|| (0..SIZE).map(|i| ((i * 31 + 17) % 251) as u8).collect());

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Probe {
    Control,
    Payload,
}

impl Probe {
    pub(super) fn suffix(self) -> &'static str {
        match self {
            Self::Control => "probe/204",
            Self::Payload => "probe/64k",
        }
    }

    pub fn request(self, plan: &ClientPlan) -> Result<Request<()>, TransportError> {
        let mut req = plan.request(Method::GET, &plan.config.subpath(self.suffix()), "")?;
        req.headers_mut().insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        Ok(req)
    }

    pub(super) fn respond(self, head: bool) -> Response<Outgoing> {
        let mut response = Response::new(Outgoing::Fixed(Bytes::new()));
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        match self {
            Self::Control => *response.status_mut() = StatusCode::NO_CONTENT,
            Self::Payload => {
                let h = response.headers_mut();
                h.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                );
                h.insert(header::CONTENT_LENGTH, SIZE.into());
                if !head {
                    *response.body_mut() = Outgoing::Fixed(PATTERN.clone());
                }
            }
        }
        response
    }
}

/// Keep dial failure separate from the HTTP deadline: only the latter can
/// indicate a cutoff. Report the exact byte count already read on timeout.
pub enum Observation {
    Failed,
    HeaderDeadline,
    Response(Response<BodyRead>),
}

pub struct BodyRead {
    pub bytes: usize,
    pub timed_out: bool,
}

pub(super) fn valid_payload<B>(response: &Response<B>) -> bool {
    response.status() == StatusCode::OK
        && response
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
            == Some(SIZE)
        && response
            .headers()
            .get(header::CONTENT_ENCODING)
            .is_none_or(|v| v.is_empty() || v == "identity")
}

impl Observation {
    fn cutoff(self) -> bool {
        match self {
            Self::Failed => false,
            Self::HeaderDeadline => true,
            Self::Response(response) => {
                valid_payload(&response)
                    && response.body().timed_out
                    && response.body().bytes <= 25 * 1024
            }
        }
    }
}

/// The adapter must dial a fresh verified Route12 socket and enforce the
/// separate 7 s dial and HTTP deadlines. An outer guard bounds a stuck adapter.
pub async fn probe_route12(
    plan: &ClientPlan,
    cancel: &CancellationToken,
    mut fresh: impl AsyncFnMut(Probe, Request<()>) -> Observation,
) -> bool {
    if plan.config.route12.is_none() {
        return false;
    }
    for probe in [Probe::Control, Probe::Payload] {
        let Ok(request) = probe.request(plan) else {
            return false;
        };
        let observation = tokio::select! {
            biased;
            () = cancel.cancelled() => return false,
            value = timeout(2 * TIMEOUT, fresh(probe, request)) => value.unwrap_or(Observation::Failed),
        };
        if probe == Probe::Payload {
            return !cancel.is_cancelled() && observation.cutoff();
        }
        let Observation::Response(response) = observation else {
            return false;
        };
        if response.status() != StatusCode::NO_CONTENT {
            return false;
        }
    }
    false
}
