//! Drive v3 request policy. Authentication and cooldown are shared by all
//! sessions of a listener. Only buffered reads may replay after an I/O error.

use std::{
    future::Future,
    sync::{Arc, Mutex as SyncMutex},
    time::Duration,
};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::{
    HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri,
    header::{AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER},
};
use serde::Deserialize;
use serde_json::Value;
use tokio::{
    sync::Mutex,
    time::{Instant, sleep, sleep_until, timeout},
};

use super::{
    FILES, Result, invalid_data,
    service::{self, ATTEMPTS, META},
};
use crate::{MemoryStreamConfig, TransportError};

const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const REFRESH_TIMEOUT: Duration = Duration::from_secs(30);
const SPACING: Duration = Duration::from_micros(12_500);
const MAX_INLINE_COOLDOWN: Duration = Duration::from_secs(60);

struct Token {
    authorization: HeaderValue,
    expires: Instant,
}

#[derive(Default)]
enum Cache {
    #[default]
    Empty,
    Valid(Arc<Token>),
    Rejected(u16),
}

#[derive(Default)]
struct Clock {
    next: Option<Instant>,
    delete: Option<Instant>,
    cooldown: Option<(Instant, StatusCode)>,
    penalty: u64,
}

pub(super) struct Api {
    client: service::Client,
    priority: service::Client,
    media: service::Client,
    form: Bytes,
    cache: Arc<Mutex<Cache>>,
    clock: Arc<SyncMutex<Clock>>,
}

#[derive(Clone, Copy)]
struct Priority;

#[derive(Clone, Copy)]
struct Media;

async fn quota(mut body: service::Body) -> bool {
    // Go classifies a 403 using only the first 8 KiB. A long or interrupted
    // error body must not turn a definite refusal into an ambiguous upload.
    const LIMIT: usize = 8192;
    let mut detail = Vec::new();
    while detail.len() < LIMIT {
        let Ok(Some(chunk)) = body.chunk(None).await else {
            break;
        };
        detail.extend_from_slice(&chunk[..chunk.len().min(LIMIT - detail.len())]);
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&detail) else {
        return false;
    };
    let error = &payload["error"];
    error["status"] == "RESOURCE_EXHAUSTED"
        || error["errors"].as_array().is_some_and(|errors| {
            errors.iter().any(|e| {
                matches!(
                    e["reason"].as_str(),
                    Some(
                        "rateLimitExceeded" | "userRateLimitExceeded" | "sharingRateLimitExceeded"
                    )
                )
            })
        })
}

impl Api {
    pub(super) fn cooling(&self) -> bool {
        self.clock
            .lock()
            .unwrap()
            .cooldown
            .is_some_and(|(until, _)| until > Instant::now())
    }

    pub(super) async fn new(
        memory: Arc<MemoryStreamConfig>,
        route: service::Route,
        pool: &service::Pool,
        form: Bytes,
    ) -> Result<Self> {
        let urls = [Uri::from_static(TOKEN_URL), Uri::from_static(FILES)];
        Ok(Self {
            client: service::Client::new(
                memory.clone(),
                route.clone(),
                48,
                pool,
                service::Role::DriveMetadata,
                &urls,
            )
            .await?,
            priority: service::Client::new(
                memory.clone(),
                route.clone(),
                8,
                pool,
                service::Role::DrivePriority,
                &urls,
            )
            .await?,
            media: service::Client::new(
                memory,
                route,
                (4 * pool.media_connections()).min(64),
                pool,
                service::Role::DriveMedia,
                &urls,
            )
            .await?,
            form,
            cache: Arc::default(),
            clock: Arc::default(),
        })
    }

    pub(super) fn session(&self) -> Self {
        Self {
            client: self.client.session(),
            priority: self.priority.session(),
            media: self.media.session(),
            form: self.form.clone(),
            cache: self.cache.clone(),
            clock: self.clock.clone(),
        }
    }

    fn cooldown(&self, status: StatusCode, headers: &HeaderMap) {
        let mut clock = self.clock.lock().unwrap();
        let now = Instant::now();
        let mut until = clock.cooldown.map_or(now, |(until, _)| until);
        if until <= now {
            if now.duration_since(until) > Duration::from_secs(60) {
                clock.penalty = 0;
            }
            clock.penalty = (clock.penalty * 2).clamp(2000, 30_000);
            until = now + Duration::from_millis(fastrand::u64(clock.penalty / 2..clock.penalty));
        }
        let maximum = Duration::from_secs(3600);
        let after = headers
            .get(RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
            .map_or_else(
                || service::retry_after(headers, true),
                |value| Duration::from_secs(value.parse().unwrap_or(u64::MAX)),
            )
            .min(maximum);
        let until = until.max(now + after);
        if clock.cooldown.is_none_or(|(previous, _)| until > previous) {
            clock.cooldown = Some((until, status));
        }
    }

    async fn pace(&self, method: &Method) -> Result<()> {
        let deadline = Instant::now() + MAX_INLINE_COOLDOWN;
        loop {
            let ready = {
                let mut clock = self.clock.lock().unwrap();
                let now = Instant::now();
                let mut ready = match clock.cooldown {
                    Some((until, status)) if until > deadline && until > now => {
                        return Err(TransportError::HttpStatus(status.as_u16()));
                    }
                    Some((until, _)) => until,
                    None => now,
                };
                if *method == Method::GET || *method == Method::DELETE {
                    ready = ready.max(clock.next.unwrap_or(now));
                }
                if *method == Method::DELETE {
                    ready = ready.max(clock.delete.unwrap_or(now));
                }
                if ready <= now {
                    if *method == Method::GET || *method == Method::DELETE {
                        clock.next = Some(now + SPACING);
                    }
                    if *method == Method::DELETE {
                        clock.delete = Some(now + Duration::from_millis(200));
                    }
                    return Ok(());
                }
                ready
            };
            sleep_until(ready).await;
        }
    }

    async fn token(&self) -> Result<Arc<Token>> {
        #[derive(Deserialize)]
        struct OAuth {
            access_token: String,
            expires_in: u64,
        }
        let mut cache = self.cache.lock().await;
        match &*cache {
            Cache::Valid(token) if token.expires > Instant::now() => return Ok(token.clone()),
            Cache::Rejected(status) => return Err(TransportError::HttpStatus(*status)),
            _ => (),
        }
        for attempt in 0..ATTEMPTS {
            self.pace(&Method::GET).await?;
            let request = Request::post(TOKEN_URL)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(self.form.clone())
                .map_err(|_| invalid_data("invalid OAuth request"))?;
            let result = timeout(REFRESH_TIMEOUT, async {
                let (parts, body) = self
                    .client
                    .download(request, META, None)
                    .await?
                    .into_parts();
                let data = if service::retryable(parts.status)
                    || parts.status == StatusCode::REQUEST_TIMEOUT
                {
                    self.cooldown(parts.status, &parts.headers);
                    Bytes::new()
                } else {
                    body.collect().await?
                };
                Ok(Response::from_parts(parts, data))
            })
            .await
            .unwrap_or(Err(TransportError::TimedOut(REFRESH_TIMEOUT)));
            let error = match result {
                Err(e) if service::transient(&e) => e,
                Err(e) => return Err(e),
                Ok(r) if r.status() == StatusCode::OK => {
                    let bad = || invalid_data("invalid Drive OAuth response");
                    let token: OAuth = serde_json::from_slice(r.body()).map_err(|_| bad())?;
                    if token.access_token.is_empty()
                        || token.access_token.len() > service::MAX_HEADER
                        || !(1..=i64::MAX as u64 / 1_000_000_000).contains(&token.expires_in)
                    {
                        return Err(bad());
                    }
                    let mut authorization =
                        HeaderValue::from_str(&format!("Bearer {}", token.access_token))
                            .map_err(|_| bad())?;
                    authorization.set_sensitive(true);
                    let life = Duration::from_secs(token.expires_in);
                    let expires = Instant::now()
                        .checked_add(life - (life / 5).min(Duration::from_secs(60)))
                        .ok_or_else(bad)?;
                    let token = Arc::new(Token {
                        authorization,
                        expires,
                    });
                    *cache = Cache::Valid(token.clone());
                    return Ok(token);
                }
                Ok(r)
                    if service::retryable(r.status())
                        || r.status() == StatusCode::REQUEST_TIMEOUT =>
                {
                    TransportError::HttpStatus(r.status().as_u16())
                }
                Ok(r) => {
                    let status = r.status().as_u16();
                    if matches!(status, 400 | 401 | 403)
                        && serde_json::from_slice::<Value>(r.body()).is_ok_and(|v| {
                            matches!(
                                v["error"].as_str(),
                                Some("invalid_grant" | "invalid_client" | "unauthorized_client")
                            )
                        })
                    {
                        *cache = Cache::Rejected(status);
                    }
                    return Err(TransportError::HttpStatus(status));
                }
            };
            if attempt + 1 == ATTEMPTS {
                return Err(error);
            }
            sleep(service::backoff(attempt)).await;
        }
        Err(invalid_data("Drive OAuth retries exhausted"))
    }

    // Redirects are only for reads. Never forward a refresh form, upload or
    // bearer credential to a redirect target on another origin.
    async fn exchange(
        &self,
        mut req: Request<Bytes>,
        limit: usize,
        rescue: Option<service::Rescue<'_>>,
    ) -> Result<Response<service::Body>> {
        for hop in 0..10 {
            let client = if req.extensions().get::<Priority>().is_some() {
                &self.priority
            } else if req.extensions().get::<Media>().is_some()
                || req.uri().path().starts_with("/upload/")
            {
                &self.media
            } else {
                &self.client
            };
            let r = client.download(req.clone(), limit, rescue).await?;
            let Some(location) = service::redirect_location(&r) else {
                return Ok(r);
            };
            if req.method() != Method::GET || hop == 9 {
                return Ok(r);
            }
            let (_, next) = service::redirect_url(req.uri(), location)?;
            if next.scheme() != "https" {
                return Ok(r);
            }
            let url = next
                .as_str()
                .parse::<Uri>()
                .map_err(|_| invalid_data("invalid Drive redirect URL"))?;
            service::endpoint(&url)?;
            if url.authority() != req.uri().authority() {
                req.headers_mut().remove(AUTHORIZATION);
            }
            *req.uri_mut() = url;
            service::release_redirect(r).await;
        }
        unreachable!("the last redirect returns the response")
    }

    pub(super) async fn request(
        &self,
        req: Request<Bytes>,
        limit: usize,
    ) -> Result<Response<Bytes>> {
        self.attempt(req, limit, ATTEMPTS).await
    }

    pub(super) async fn media_object(
        &self,
        mut req: Request<Bytes>,
        limit: usize,
    ) -> Result<Response<Bytes>> {
        req.extensions_mut().insert(Media);
        self.request(req, limit).await
    }

    pub(super) fn media<'a>(
        &'a self,
        mut req: Request<Bytes>,
        limit: usize,
        rescue: Option<service::Rescue<'a>>,
        alternate: bool,
    ) -> BoxFuture<'a, Result<Response<service::Body>>> {
        req.extensions_mut().insert(Media);
        if alternate {
            req.extensions_mut().insert(Priority);
        }
        let attempts = if alternate { 1 } else { ATTEMPTS };
        Box::pin(self.execute_attempts(req, limit, rescue, attempts, |body| {
            std::future::ready(Ok(body))
        }))
    }

    pub(super) fn attempt(
        &self,
        req: Request<Bytes>,
        limit: usize,
        attempts: u32,
    ) -> BoxFuture<'_, Result<Response<Bytes>>> {
        self.buffered(req, limit, false, None, attempts)
    }

    pub(super) fn buffered<'a>(
        &'a self,
        mut req: Request<Bytes>,
        limit: usize,
        priority: bool,
        rescue: Option<service::Rescue<'a>>,
        attempts: u32,
    ) -> BoxFuture<'a, Result<Response<Bytes>>> {
        if priority {
            req.extensions_mut().insert(Priority);
        }
        // A Drive dial can hold a mutation, its exact probe and W1 together.
        // Keep HTTP/TLS state out of all the enclosing futures.
        Box::pin(
            self.execute_attempts(req, limit, rescue, attempts, move |body| {
                body.collect_with(rescue)
            }),
        )
    }

    async fn execute_attempts<T, F: Future<Output = Result<T>>>(
        &self,
        mut req: Request<Bytes>,
        limit: usize,
        rescue: Option<service::Rescue<'_>>,
        attempts: u32,
        success: impl Fn(service::Body) -> F,
    ) -> Result<Response<T>> {
        let read = req.method() == Method::GET;
        let mut unauthorized = false;
        for attempt in 0..attempts {
            let token = self.token().await?;
            self.pace(req.method()).await?;
            if token.expires <= Instant::now()
                || !matches!(&*self.cache.lock().await, Cache::Valid(t) if Arc::ptr_eq(t, &token))
            {
                continue;
            }
            req.headers_mut()
                .insert(AUTHORIZATION, token.authorization.clone());
            let response = async {
                let (parts, body) = self
                    .exchange(req.clone(), limit, rescue)
                    .await?
                    .into_parts();
                if parts.status.is_success() {
                    let body = success(body).await?;
                    return Ok(Ok(Response::from_parts(parts, body)));
                }
                // 429/5xx with Retry-After update the clock as soon as the
                // headers arrive, even if the body never starts.
                let mut limited = parts.status == StatusCode::TOO_MANY_REQUESTS;
                if limited
                    || service::retryable(parts.status) && parts.headers.contains_key(RETRY_AFTER)
                {
                    self.cooldown(parts.status, &parts.headers);
                } else if parts.status == StatusCode::FORBIDDEN && quota(body).await {
                    self.cooldown(parts.status, &parts.headers);
                    limited = true;
                }
                Ok(Err((parts.status, limited)))
            };
            let error = match Box::pin(response).await {
                Err(e @ TransportError::TimedOut(d)) if d == service::RESCUE => return Err(e),
                Err(e) if read && service::transient(&e) => e,
                Err(e) => return Err(e),
                Ok(Ok(r)) => return Ok(r),
                Ok(Err((status, limited))) => {
                    let error = TransportError::HttpStatus(status.as_u16());
                    if status == StatusCode::UNAUTHORIZED {
                        let mut cache = self.cache.lock().await;
                        if matches!(&*cache, Cache::Valid(t) if Arc::ptr_eq(t, &token)) {
                            *cache = Cache::Empty;
                        }
                        if unauthorized {
                            return Err(error);
                        }
                        unauthorized = true;
                    } else if !(limited || read && service::retryable(status)) {
                        return Err(error);
                    }
                    error
                }
            };
            if attempt + 1 == attempts {
                return Err(error);
            }
            sleep(service::backoff(attempt)).await;
        }
        Err(invalid_data("Drive request retries exhausted"))
    }
}
