//! HTTP operation templates from transport/internet/xdrive/template.go.

#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use data_encoding::BASE64;
use http::{HeaderName, HeaderValue, Method, Request, StatusCode, Uri};
use regex::bytes::{Regex, RegexBuilder};
use serde::Deserialize;
use serde_json::Value;
use tokio::{
    sync::Mutex,
    time::{Instant, sleep},
};
use xrustcore_core::async_trait;
use xrustcore_proto::xray::transport::internet::xdrive::Config;

use super::{
    InvalidConfig, MAX_ENTRIES, Result, Storage, UnsupportedSetting, invalid_data, safe_name,
    service::{self, ATTEMPTS, LIST, MAX_HEADER, MAX_PAGES, META, Pool, query},
};
use crate::{MemoryStreamConfig, TransportError};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Auth {
    #[serde(rename = "type")]
    kind: String,
    header: HashMap<String, String>,
    username: String,
    password: String,
    token_url: String,
    form: BTreeMap<String, String>,
    token_path: String,
    expiry_path: String,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Op {
    method: String,
    url: String,
    headers: HashMap<String, String>,
    body: String,
    names_regex: String,
    next_page_path: String,
    href_path: String,
    href_method: String,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Retry {
    status: Vec<u16>,
    rate_reason: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Definition {
    flatten: bool,
    concurrency: i64,
    auth: Auth,
    put: Op,
    get: Op,
    delete: Op,
    list: Op,
    retry: Retry,
}

#[derive(Default, Clone, Copy)]
struct Vars<'a> {
    name: &'a str,
    prefix: &'a str,
    page: &'a str,
    data: &'a str,
    token: &'a str,
}

pub(super) struct Template {
    def: Definition,
    names: Regex,
    folder: String,
    secrets: Vec<String>,
    urls: Vec<Uri>,
    pool: Pool,
}

pub(super) struct Service {
    t: Arc<Template>,
    client: service::Client,
    token: Arc<Mutex<Option<(String, Instant)>>>,
}

fn walk<'a>(mut value: &'a Value, path: &str) -> Option<&'a Value> {
    for key in path.split('.') {
        value = value.as_object()?.get(key)?;
    }
    Some(value)
}

fn json(bytes: &[u8]) -> Result<Value> {
    serde_json::from_slice(bytes).map_err(|_| invalid_data("invalid XDrive metadata JSON"))
}

fn field<'a>(value: &'a Value, path: &str) -> Option<&'a str> {
    walk(value, path)?.as_str().filter(|s| !s.is_empty())
}

fn method(value: &str) -> Result<Method> {
    if value.is_empty() {
        return Ok(Method::GET);
    }
    value
        .parse()
        .map_err(|_| InvalidConfig("invalid XDrive template method"))
}

fn url(value: &str) -> Result<Uri> {
    let uri = value
        .parse()
        .map_err(|_| InvalidConfig("invalid XDrive template URL"))?;
    service::endpoint(&uri)?;
    Ok(uri)
}

impl Template {
    pub(super) fn parse(c: Config) -> Result<Self> {
        if c.template.len() > META
            || c.remote_folder.len() > MAX_HEADER
            || c.secrets.iter().any(|s| s.len() > MAX_HEADER)
        {
            return Err(InvalidConfig("oversized XDrive template settings"));
        }
        let def: Definition = serde_json::from_str(&c.template)
            .map_err(|_| InvalidConfig("invalid XDrive template JSON"))?;
        if !matches!(
            def.auth.kind.as_str(),
            "" | "none" | "static" | "basic" | "oauth2"
        ) {
            return Err(UnsupportedSetting("XDrive template auth type"));
        }
        if !def.list.next_page_path.is_empty() && !def.list.url.contains("{pageToken}") {
            return Err(InvalidConfig("paginated XDrive list needs {pageToken}"));
        }
        let names = RegexBuilder::new(&def.list.names_regex)
            .size_limit(2 << 20)
            .build()
            .map_err(|_| InvalidConfig("invalid XDrive namesRegex"))?;
        if names.captures_len() < 2 {
            return Err(InvalidConfig("XDrive namesRegex needs a capture group"));
        }
        let mut t = Self {
            def,
            names,
            folder: c.remote_folder,
            secrets: c.secrets,
            urls: Vec::new(),
            pool: Pool::parse(c.xmux)?,
        };
        for op in [&t.def.put, &t.def.get, &t.def.delete, &t.def.list] {
            let vars = Vars {
                name: "sessions/1-a",
                prefix: "sessions",
                token: "token",
                ..Vars::default()
            };
            let req = t.request(op, vars, None, Bytes::new())?;
            t.urls.push(req.uri().clone());
            method(&op.href_method)?;
        }
        if t.def.auth.kind == "oauth2" {
            t.urls.push(url(&t.def.auth.token_url)?);
        }
        Ok(t)
    }

    pub(super) async fn open(
        self: Box<Self>,
        memory: Arc<MemoryStreamConfig>,
        route: service::Route,
    ) -> Result<Service> {
        let n = if self.def.concurrency <= 0 {
            64
        } else {
            self.def.concurrency.min(256) as usize
        };
        let client =
            service::Client::new(memory, route, n, &self.pool, service::Role::Wal, &self.urls)
                .await?;
        Ok(Service {
            t: Arc::from(self),
            client,
            token: Arc::default(),
        })
    }

    // Expand once: braces in a secret, page token or payload are data, not
    // another round of substitutions. Preserve literal JSON braces.
    fn subst(&self, text: &str, vars: Vars<'_>, limit: usize) -> Result<String> {
        let mut parts = text.split('{');
        let mut out = parts.next().unwrap_or_default().to_owned();
        for part in parts {
            let value = part.split_once('}').and_then(|(key, rest)| {
                let value = match key {
                    "folder" => &self.folder,
                    "name" => vars.name,
                    "prefix" => vars.prefix,
                    "pageToken" => vars.page,
                    "data" => vars.data,
                    "token" => vars.token,
                    _ => {
                        let index = key.strip_prefix("secret")?;
                        if index.len() > 1 && index.starts_with('0')
                            || !index.bytes().all(|b| b.is_ascii_digit())
                        {
                            return None;
                        }
                        self.secrets.get(index.parse::<usize>().ok()?)?
                    }
                };
                Some((value, rest))
            });
            let (value, rest) = value.unwrap_or(("{", part));
            if out.len() + value.len() + rest.len() > limit {
                return Err(InvalidConfig("oversized XDrive substitution"));
            }
            out.push_str(value);
            out.push_str(rest);
        }
        if out.len() > limit {
            return Err(InvalidConfig("oversized XDrive substitution"));
        }
        Ok(out)
    }

    fn request(
        &self,
        op: &Op,
        vars: Vars<'_>,
        href: Option<&str>,
        body: Bytes,
    ) -> Result<Request<Bytes>> {
        let mut req = Request::new(body);
        let mut values = HashMap::new();
        if let Some(href) = href {
            // A second, pre-signed request must not inherit credentials.
            *req.uri_mut() = url(href)?;
            *req.method_mut() = method(&op.href_method)?;
        } else {
            *req.uri_mut() = url(&self.subst(&op.url, vars, MAX_HEADER)?)?;
            *req.method_mut() = method(&op.method)?;
            let auth = &self.def.auth;
            let mut budget = MAX_HEADER;
            let mut add = |k: &str, v: &str| -> Result<()> {
                let value = self.subst(v, vars, budget)?;
                budget -= value.len();
                values.insert(k.to_ascii_lowercase(), value);
                Ok(())
            };
            if matches!(auth.kind.as_str(), "static" | "oauth2") {
                for (k, v) in &auth.header {
                    add(k, v)?;
                }
            }
            for (k, v) in &op.headers {
                add(k, v)?;
            }
            if auth.kind == "basic" && !values.contains_key("authorization") {
                let user = self.subst(&auth.username, vars, MAX_HEADER)?;
                let password = self.subst(&auth.password, vars, MAX_HEADER)?;
                let encoded = BASE64.encode(format!("{user}:{password}").as_bytes());
                values.insert("authorization".into(), format!("Basic {encoded}"));
            }
        }
        let mut total = 0;
        for (k, v) in values {
            total += k.len() + v.len();
            if total > MAX_HEADER
                || matches!(
                    k.as_str(),
                    "content-length"
                        | "transfer-encoding"
                        | "host"
                        | "connection"
                        | "upgrade"
                        | "te"
                        | "trailer"
                )
            {
                return Err(InvalidConfig("invalid XDrive template headers"));
            }
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|_| InvalidConfig("invalid XDrive header name"))?;
            let value = HeaderValue::from_str(&v)
                .map_err(|_| InvalidConfig("invalid XDrive header value"))?;
            req.headers_mut().insert(name, value);
        }
        Ok(req)
    }

    fn stored(&self, name: &str) -> String {
        if self.def.flatten {
            name.replace('/', "~")
        } else {
            name.into()
        }
    }
}

impl Service {
    async fn token(&self) -> Result<String> {
        let mut cache = self.token.lock().await;
        if let Some((token, expires)) = &*cache
            && *expires > Instant::now()
        {
            return Ok(token.clone());
        }
        let auth = &self.t.def.auth;
        let mut form = String::new();
        for (k, v) in &auth.form {
            if !form.is_empty() {
                form.push('&');
            }
            form.push_str(&query(k));
            form.push('=');
            form.push_str(&query(&self.t.subst(v, Vars::default(), MAX_HEADER)?));
            if form.len() > META {
                return Err(InvalidConfig("oversized XDrive OAuth form"));
            }
        }
        let req = Request::post(url(&auth.token_url)?)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Bytes::from(form))
            .map_err(|_| InvalidConfig("invalid XDrive OAuth request"))?;
        let response = self.client.request(req, META).await?;
        if response.status() != StatusCode::OK {
            return Err(TransportError::HttpStatus(response.status().as_u16()));
        }
        let response = json(response.body())?;
        let path = if auth.token_path.is_empty() {
            "access_token"
        } else {
            &auth.token_path
        };
        let token =
            field(&response, path).ok_or_else(|| invalid_data("missing XDrive OAuth token"))?;
        let mut lifetime = walk(&response, &auth.expiry_path)
            .and_then(Value::as_f64)
            // Go's object-only JSON path decoder truncates fractional seconds.
            .filter(|&n| n >= 1.0 && n < i64::MAX as f64)
            .map(|n| n as u64)
            .unwrap_or(3600)
            .min(365 * 86400);
        if lifetime > 60 {
            lifetime -= 60;
        }
        *cache = Some((token.into(), Instant::now() + Duration::from_secs(lifetime)));
        Ok(token.into())
    }

    async fn execute(
        &self,
        op: &Op,
        vars: Vars<'_>,
        href: Option<&str>,
        body: Bytes,
        limit: usize,
    ) -> Result<Option<Bytes>> {
        let retry = &self.t.def.retry;
        for attempt in 0..ATTEMPTS {
            let oauth = href.is_none() && self.t.def.auth.kind == "oauth2";
            let token = if oauth {
                match self.token().await {
                    Ok(token) => token,
                    Err(error)
                        if attempt + 1 < ATTEMPTS
                            && (service::transient(&error)
                                || matches!(
                                    &error,
                                    TransportError::HttpStatus(408 | 429 | 500..=599)
                                )) =>
                    {
                        sleep(service::backoff(attempt)).await;
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            } else {
                String::new()
            };
            let req = self.t.request(
                op,
                Vars {
                    token: &token,
                    ..vars
                },
                href,
                body.clone(),
            )?;
            let error = match self.client.request(req, limit).await {
                Ok(response) => {
                    let status = response.status();
                    let data = response.into_body();
                    if oauth && status == StatusCode::UNAUTHORIZED {
                        let mut cache = self.token.lock().await;
                        if cache.as_ref().is_some_and(|(t, _)| t == &token) {
                            *cache = None;
                        }
                    } else if !retry.status.contains(&status.as_u16())
                        && !(status == StatusCode::FORBIDDEN
                            && !retry.rate_reason.is_empty()
                            && json(&data).is_ok_and(|v| field(&v, &retry.rate_reason).is_some()))
                    {
                        return match status {
                            StatusCode::NOT_FOUND => Ok(None),
                            s if s.is_success() => Ok(Some(data)),
                            _ => Err(TransportError::HttpStatus(status.as_u16())),
                        };
                    }
                    TransportError::HttpStatus(status.as_u16())
                }
                Err(e) if service::transient(&e) => e,
                Err(e) => return Err(e),
            };
            if attempt + 1 == ATTEMPTS {
                return Err(error);
            }
            sleep(service::backoff(attempt)).await;
        }
        Err(invalid_data("XDrive HTTP retries exhausted"))
    }

    async fn run(
        &self,
        op: &Op,
        vars: Vars<'_>,
        body: Bytes,
        limit: usize,
    ) -> Result<Option<Bytes>> {
        if op.href_path.is_empty() {
            return self.execute(op, vars, None, body, limit).await;
        }
        let Some(payload) = self.execute(op, vars, None, Bytes::new(), META).await? else {
            return Ok(None);
        };
        let metadata = json(&payload)?;
        let href =
            field(&metadata, &op.href_path).ok_or_else(|| invalid_data("missing XDrive href"))?;
        self.execute(op, vars, Some(href), body, limit).await
    }

    async fn names(&self, prefix: &str) -> Result<Vec<String>> {
        let op = &self.t.def.list;
        let mut page = String::new();
        let mut seen = HashSet::new();
        let mut names = Vec::new();
        loop {
            let vars = Vars {
                prefix,
                page: &page,
                ..Vars::default()
            };
            let Some(payload) = self.run(op, vars, Bytes::new(), LIST).await? else {
                if page.is_empty() {
                    return Ok(names);
                }
                return Err(TransportError::HttpStatus(404));
            };
            for (index, captures) in self.t.names.captures_iter(&payload).enumerate() {
                if index >= MAX_ENTRIES {
                    return Err(invalid_data("too many XDrive name matches"));
                }
                if let Some(name) = captures.get(1)
                    && name.len() <= 1024
                    && let Ok(name) = std::str::from_utf8(name.as_bytes())
                    && name.split('~').all(safe_name)
                {
                    if names.len() >= MAX_ENTRIES {
                        return Err(invalid_data("too many XDrive objects"));
                    }
                    names.push(name.to_owned());
                }
            }
            if op.next_page_path.is_empty() {
                break;
            }
            let response = json(&payload)?;
            match walk(&response, &op.next_page_path) {
                None | Some(Value::Null) => break,
                Some(Value::String(s)) if s.is_empty() => break,
                Some(Value::String(s)) if s.len() <= 4096 => page = query(s),
                _ => return Err(invalid_data("invalid XDrive page token")),
            }
            if seen.len() >= MAX_PAGES || !seen.insert(page.clone()) {
                return Err(invalid_data("XDrive pagination did not advance"));
            }
        }
        Ok(names)
    }

    async fn delete_object(&self, name: &str) -> Result<()> {
        self.run(
            &self.t.def.delete,
            Vars {
                name,
                ..Vars::default()
            },
            Bytes::new(),
            META,
        )
        .await?;
        Ok(())
    }
}

#[async_trait]
impl Storage for Service {
    fn session(&self) -> Option<super::Store> {
        Some(Arc::new(Self {
            t: self.t.clone(),
            client: self.client.session(),
            token: self.token.clone(),
        }))
    }

    fn needs_commit(&self) -> bool {
        true
    }

    async fn put(&self, name: &str, data: Bytes) -> Result<()> {
        let op = &self.t.def.put;
        let name = self.t.stored(name);
        let mut vars = Vars {
            name: &name,
            ..Vars::default()
        };
        let encoded;
        let body = if op.body.is_empty() {
            data
        } else {
            encoded = BASE64.encode(&data);
            vars.data = &encoded;
            self.t.subst(&op.body, vars, LIST)?.into()
        };
        self.run(op, vars, body, META)
            .await?
            .ok_or(TransportError::HttpStatus(404))?;
        Ok(())
    }

    async fn get(&self, name: &str, limit: usize) -> Result<Option<Bytes>> {
        let name = self.t.stored(name);
        self.run(
            &self.t.def.get,
            Vars {
                name: &name,
                ..Vars::default()
            },
            Bytes::new(),
            limit,
        )
        .await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let prefix = self.t.stored(prefix);
        let names = self.names(&prefix).await?;
        if !self.t.def.flatten {
            return Ok(names);
        }
        let want = prefix + "~";
        let mut seen = HashSet::new();
        Ok(names
            .iter()
            .filter_map(|s| s.strip_prefix(&want)?.split('~').next())
            .filter(|s| seen.insert(*s))
            .map(str::to_owned)
            .collect())
    }

    async fn delete(&self, name: &str) -> Result<()> {
        let flat = self.t.stored(name);
        // Only a session namespace has descendants. Retrieve every page
        // before any deletion so offset-based pagination stays stable.
        if self.t.def.flatten && name.starts_with("streams/") && name.matches('/').count() == 1 {
            let want = format!("{flat}~");
            let mut names = self.names(&want).await?;
            names.sort_unstable();
            names.dedup();
            for key in names.iter().filter(|s| s.starts_with(&want)) {
                self.delete_object(key).await?;
            }
        }
        self.delete_object(&flat).await
    }
}
