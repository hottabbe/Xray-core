//! Google Drive has no unique path keys. A scoped listing admits a lazy
//! ring of generated file IDs; subsequent operations address those IDs only.

mod api;
mod session;
#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use data_encoding::BASE64;
use http::{
    Method, Request, StatusCode,
    header::{
        ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, DATE, ETAG,
        RANGE,
    },
};
use serde::{
    Deserialize, Deserializer,
    de::{DeserializeOwned, Error as _, SeqAccess, Visitor},
};
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::time::{Instant, sleep, timeout};
use xrustcore_proto::xray::transport::internet::xdrive::Config;

use super::{
    InvalidConfig, MAX_ENTRIES, Result, invalid_data, random_id, safe_name,
    service::{self, LIST, MAX_HEADER, MAX_PAGES, META, query},
    slots::{self, Frame, Ring, Table},
};
use crate::{MemoryStreamConfig, TransportError};
pub(super) use session::Session;

const FILES: &str = "https://www.googleapis.com/drive/v3/files";
const UPLOAD: &str = "https://www.googleapis.com/upload/drive/v3/files";
const APP_DATA: &str = "appDataFolder";
const INLINE_RING: usize = 12 << 10;
const CLAIM: &str = "xdriveAccepted";
const RECONNECT_GRACE: Duration = Duration::from_secs(45);
pub(super) const RETENTION: Duration = Duration::from_secs(60 + RECONNECT_GRACE.as_secs());

fn retry_probe(error: &TransportError) -> bool {
    service::transient(error)
        || matches!(error, TransportError::HttpStatus(code)
            if StatusCode::from_u16(*code).is_ok_and(service::retryable))
}

pub(super) struct Settings {
    folder: String,
    form: Bytes,
    pool: service::Pool,
}

impl Settings {
    pub(super) fn parse(c: Config) -> Result<Self> {
        if c.remote_folder.is_empty()
            || c.remote_folder.len() > 4096
            || c.remote_folder.chars().any(char::is_control)
            || c.secrets.len() != 3
            || c.secrets
                .iter()
                .any(|s| s.is_empty() || s.len() > MAX_HEADER)
        {
            return Err(InvalidConfig(
                "Drive needs folder ID, client ID, client secret and refresh token",
            ));
        }
        let form = format!(
            "client_id={}&client_secret={}&grant_type=refresh_token&refresh_token={}",
            query(&c.secrets[0]),
            query(&c.secrets[1]),
            query(&c.secrets[2])
        );
        Ok(Self {
            folder: c.remote_folder,
            form: form.into(),
            pool: service::Pool::parse(c.xmux)?,
        })
    }

    pub(super) async fn open(
        self,
        memory: Arc<MemoryStreamConfig>,
        front: Option<xrustcore_net::Destination>,
    ) -> Result<DriveStorage> {
        Ok(DriveStorage {
            api: api::Api::new(memory, front, &self.pool, self.form).await?,
            media_connections: self.pool.media_connections(),
            space: if self.folder == APP_DATA {
                APP_DATA
            } else {
                "drive"
            },
            folder: self.folder,
            claimant: random_id()?,
        })
    }
}

pub(super) struct DriveStorage {
    api: api::Api,
    media_connections: usize,
    folder: String,
    space: &'static str,
    claimant: String,
}

impl DriveStorage {
    fn session(&self) -> Arc<Self> {
        Arc::new(Self {
            api: self.api.session(),
            media_connections: self.media_connections,
            folder: self.folder.clone(),
            space: self.space,
            claimant: self.claimant.clone(),
        })
    }
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct File {
    id: String,
    name: String,
    description: String,
    #[serde(deserialize_with = "bounded_array::<_, _, 100>")]
    parents: Vec<String>,
    mime_type: String,
    trashed: bool,
    properties: Properties,
    created_time: String,
}

#[derive(Default, Deserialize)]
struct Properties {
    #[serde(rename = "xdriveAccepted")]
    owner: Option<String>,
    #[serde(rename = "xdrivePrev")]
    previous: Option<String>,
}

// Bound allocations during deserialization: a page of tiny JSON objects
// could otherwise expand to millions of full File structs before validation.
fn bounded_array<'de, D, T, const MAX: usize>(d: D) -> std::result::Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Array<T, const N: usize>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for Array<T, N> {
        type Value = Vec<T>;

        fn expecting(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(fmt, "at most {N} items")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Vec<T>, A::Error> {
            let mut items = Vec::new();
            while let Some(item) = seq.next_element()? {
                if items.len() == N {
                    return Err(A::Error::invalid_length(N + 1, &self));
                }
                items.push(item);
            }
            Ok(items)
        }
    }
    d.deserialize_seq(Array::<T, MAX>(std::marker::PhantomData))
}

impl File {
    fn regular(&self) -> bool {
        !self.trashed
            && !self.mime_type.is_empty()
            && !self.mime_type.starts_with("application/vnd.google-apps.")
    }
}

pub(super) struct Listed {
    file: File,
    created: Instant,
}

impl Listed {
    pub(super) fn created(&self) -> Instant {
        self.created
    }

    pub(super) fn id(&self) -> &str {
        &self.file.id
    }
}

// Server-side IDs come from an untrusted announcement. A read, including
// readback of an ambiguous mutation, must bind them to this exact name and
// canonical parent. Client-side IDs came directly from files.generateIds.
struct Binding<'a> {
    id: &'a str,
    name: String,
    parent: Option<&'a str>,
}

fn decode<T: DeserializeOwned>(data: &[u8]) -> Result<T> {
    serde_json::from_slice(data).map_err(|_| invalid_data("invalid Drive JSON"))
}

fn get(target: String) -> Result<Request<Bytes>> {
    Request::get(target)
        .body(Bytes::new())
        .map_err(|_| invalid_data("invalid Drive URL"))
}

fn multipart(metadata: &[u8], data: &[u8], seq: Option<i64>) -> Result<(String, Bytes)> {
    let tag = seq.map(i64::to_be_bytes);
    let mut body = Vec::with_capacity(metadata.len() + data.len() + 512);
    loop {
        let boundary = random_id()?;
        body.clear();
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n")
                .as_bytes(),
        );
        body.extend_from_slice(metadata);
        body.extend_from_slice(
            format!("\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n")
                .as_bytes(),
        );
        for block in data.chunks(slots::BLOCK) {
            if let Some(tag) = tag {
                body.extend_from_slice(&tag);
            }
            body.extend_from_slice(block);
        }
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        if body
            .windows(boundary.len())
            .filter(|w| *w == boundary.as_bytes())
            .count()
            == 3
        {
            return Ok((
                format!("multipart/related; boundary={boundary}"),
                body.into(),
            ));
        }
    }
}

impl DriveStorage {
    async fn lookup(&self, path: &str) -> Result<Vec<(File, Option<Instant>)>> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Page {
            #[serde(deserialize_with = "bounded_array::<_, _, 1000>")]
            files: Vec<File>,
            #[serde(default)]
            next_page_token: String,
            #[serde(default)]
            incomplete_search: bool,
        }
        let sessions = path == "sessions";
        let flat = path.replace('/', "~");
        let prefix = format!("{flat}~");
        let quote = |v: &str| v.replace('\\', "\\\\").replace('\'', "\\'");
        let exact = path.starts_with("sessions/");
        let tree = path.starts_with("streams/");
        let children = format!("name contains '{}'", quote(&prefix));
        let filter = if exact {
            format!("name = '{}'", quote(&flat))
        } else if tree {
            format!("name = '{}' or {children}", quote(&flat))
        } else {
            children
        };
        let filter = format!(
            "'{}' in parents and trashed = false and mimeType != 'application/vnd.google-apps.folder' and ({filter})",
            quote(&self.folder)
        );
        let extra = if sessions {
            ",description,createdTime"
        } else {
            ""
        };
        let fields = format!(
            "nextPageToken,incompleteSearch,files(id,name,mimeType,parents,trashed{extra})"
        );
        let base = format!(
            "{FILES}?fields={}&includeItemsFromAllDrives=true&pageSize=1000&q={}&spaces={}&supportsAllDrives=true",
            query(&fields),
            query(&filter),
            self.space
        );
        let mut url = base.clone();
        let mut seen = HashSet::new();
        let mut files = Vec::new();
        let mut budget = LIST;
        loop {
            let r = self.api.request(get(url)?, budget).await?;
            budget -= r.body().len();
            let page: Page = decode(r.body())?;
            if page.incomplete_search {
                return Err(invalid_data("incomplete Drive search"));
            }
            let now = Instant::now();
            let served = r
                .headers()
                .get(DATE)
                .and_then(|v| httpdate::parse_http_date(v.to_str().ok()?).ok());
            if sessions && !page.files.is_empty() && served.is_none() {
                return Err(invalid_data("missing Drive listing date"));
            }
            for f in page.files {
                let under = !exact && f.name.starts_with(&prefix);
                let matched = (exact || tree) && f.name == flat;
                if !f.regular()
                    || (!sessions && !slots::valid_id(&f.id))
                    || !(under || matched)
                    || (!matches!(self.folder.as_str(), "root" | APP_DATA)
                        && !f.parents.contains(&self.folder))
                {
                    continue;
                }
                // One broken entry invalidates its name (even across pages),
                // not all unrelated announcements in the same folder.
                let created = served.filter(|_| sessions).and_then(|served| {
                    let t = OffsetDateTime::parse(&f.created_time, &Rfc3339).ok()?;
                    let age = (OffsetDateTime::from(served) - t)
                        .try_into()
                        .unwrap_or_default();
                    now.checked_sub(age)
                });
                if files.len() == MAX_ENTRIES {
                    return Err(invalid_data("too many Drive files"));
                }
                files.push((f, created));
            }
            let next = page.next_page_token;
            if next.is_empty() {
                return Ok(files);
            }
            if next.len() > 4096 || seen.len() >= MAX_PAGES || !seen.insert(next.clone()) {
                return Err(invalid_data("Drive pagination did not advance"));
            }
            url = format!("{base}&pageToken={}", query(&next));
        }
    }

    pub(super) async fn announcements(&self) -> Result<Vec<(String, Listed)>> {
        let mut entries = BTreeMap::new();
        for (file, created) in self.lookup("sessions").await? {
            if let Some(name) = file.name.strip_prefix("sessions~").filter(|s| safe_name(s)) {
                // A duplicate name remains ineligible on subsequent pages.
                entries
                    .entry(name.to_owned())
                    .and_modify(|v| *v = None)
                    .or_insert_with(|| {
                        let created = created?;
                        slots::valid_id(&file.id).then_some(Listed { file, created })
                    });
            }
        }
        Ok(entries
            .into_iter()
            .filter_map(|(name, f)| Some((name, f?)))
            .collect())
    }

    pub(super) async fn stream_ids(&self) -> Result<Vec<String>> {
        let mut ids = BTreeSet::new();
        for (file, _) in self.lookup("streams").await? {
            if let Some(id) = file
                .name
                .strip_prefix("streams~")
                .and_then(|s| s.split('~').next())
                .filter(|s| safe_name(s))
            {
                ids.insert(id.to_owned());
            }
        }
        Ok(ids.into_iter().collect())
    }

    async fn delete(&self, id: &str) -> Result<()> {
        let req = Request::delete(format!("{FILES}/{id}?supportsAllDrives=true"))
            .body(Bytes::new())
            .map_err(|_| invalid_data("invalid Drive delete"))?;
        match self.api.request(req, 4096).await {
            Ok(_) | Err(TransportError::HttpStatus(404)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub(super) async fn delete_announcement(&self, name: &str, id: &str) -> Result<()> {
        if !safe_name(name) {
            return Err(invalid_data("invalid Drive announcement"));
        }
        // A queued delete may outlive a rename, move or replacement.
        let files = self.lookup(&format!("sessions/{name}")).await?;
        if let [(file, _)] = files.as_slice()
            && file.id == id
        {
            self.delete(id).await?;
        }
        Ok(())
    }

    pub(super) async fn delete_stream(&self, session: &str) -> Result<()> {
        if !safe_name(session) {
            return Err(invalid_data("invalid Drive session"));
        }
        for (file, _) in self.lookup(&format!("streams/{session}")).await? {
            self.delete(&file.id).await?;
        }
        Ok(())
    }

    async fn read_slot(&self, binding: &Binding<'_>, priority: bool) -> Result<File> {
        let fields = "id,name,parents,trashed,mimeType,description,properties";
        let req = get(format!(
            "{FILES}/{}?fields={fields}&supportsAllDrives=true",
            binding.id
        ))?;
        let response = if priority {
            self.api.priority(req, MAX_HEADER).await?
        } else {
            self.api.request(req, MAX_HEADER).await?
        };
        let f: File = decode(response.body())?;
        if !f.regular()
            || f.id != binding.id
            || f.name != binding.name
            || binding
                .parent
                .is_some_and(|p| !f.parents.iter().any(|id| id == p))
        {
            return Err(invalid_data("Drive file outside session scope"));
        }
        Ok(f)
    }

    async fn media(&self, id: &str, limit: usize) -> Result<Bytes> {
        let req = get(format!("{FILES}/{id}?alt=media&supportsAllDrives=true"))?;
        let r = self.api.request(req, limit).await?;
        if r.status() != StatusCode::OK {
            return Err(invalid_data("invalid Drive media status"));
        }
        Ok(r.into_body())
    }

    // The slot's description has already been checked. A partial download
    // resumes at the first incomplete tagged block, never midway through it.
    async fn frame_media(
        &self,
        id: &str,
        frame: &Frame,
        size: usize,
        session: Option<&Session>,
    ) -> Result<Bytes> {
        if !(1..=4 << 20).contains(&size) {
            return Err(invalid_data("oversized Drive frame"));
        }
        const BLOCK_WIRE: usize = slots::BLOCK + 8;
        let total = size + size.div_ceil(slots::BLOCK) * 8;
        let mut data = Vec::with_capacity(size);
        let tag = frame.seq.to_be_bytes();
        let bad = || invalid_data("stale or invalid Drive media");
        let mut stale = false;
        let mut alternate = false;
        let mut previous_start = None;
        let mut etag = None;
        for attempt in 0..service::ATTEMPTS {
            if attempt != 0 {
                sleep(Duration::from_millis(200)).await;
            }
            let start = data.len();
            let offset = start / slots::BLOCK * BLOCK_WIRE;
            let mut req = get(format!("{FILES}/{id}?alt=media&supportsAllDrives=true"))?;
            req.headers_mut()
                .insert(ACCEPT_ENCODING, http::HeaderValue::from_static("identity"));
            if offset != 0 {
                let range = format!("bytes={offset}-{}", total - 1);
                req.headers_mut()
                    .insert(RANGE, range.parse().map_err(|_| bad())?);
            }
            let response = if std::mem::take(&mut alternate) {
                self.api.media_rescue(req, total, total - offset).await
            } else if let Some(session) = session.filter(|_| attempt == 0) {
                tokio::select! {
                    biased;
                    result = self.api.execute(req, total, Some(total - offset)) => result,
                    () = session.rescue_media(frame.seq) => {
                        alternate = true;
                        continue;
                    }
                }
            } else {
                self.api.execute(req, total, Some(total - offset)).await
            };
            let r = match response {
                Err(TransportError::HttpStatus(404 | 416)) if !stale => {
                    stale = true;
                    continue;
                }
                r => r?,
            };
            let headers = r.headers();
            let only = |key| {
                let mut values = headers.get_all(key).iter();
                let value = values.next();
                if values.next().is_some() {
                    return Err(bad());
                }
                Ok(value)
            };
            if only(CONTENT_ENCODING)?
                .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
            {
                return Err(bad());
            }
            let range = only(CONTENT_RANGE)?;
            let from = match r.status() {
                StatusCode::OK if range.is_none() => Some(0),
                StatusCode::PARTIAL_CONTENT if offset != 0 => range
                    .filter(|v| **v == format!("bytes {offset}-{}/{total}", total - 1))
                    .map(|_| offset),
                _ => return Err(bad()),
            };
            let length = only(CONTENT_LENGTH)?
                .map(|value| {
                    let value = value.to_str().map_err(|_| bad())?;
                    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(bad());
                    }
                    value.parse::<usize>().map_err(|_| bad())
                })
                .transpose()?;
            let Some(from) = from.filter(|&from| length.is_none_or(|n| n == total - from)) else {
                // A shorter generation can be temporarily visible under the same ID.
                if !stale {
                    stale = true;
                    continue;
                }
                return Err(bad());
            };
            let response_tag = only(ETAG)?;
            if let Some(value) = response_tag {
                let tag = value.as_bytes();
                let opaque = tag.strip_prefix(b"W/").unwrap_or(tag);
                if opaque
                    .strip_prefix(b"\"")
                    .and_then(|value| value.strip_suffix(b"\""))
                    .is_none_or(|value| {
                        !value
                            .iter()
                            .all(|&b| b == 0x21 || (0x23..=0x7e).contains(&b) || b >= 0x80)
                    })
                    || etag.as_ref().is_some_and(|saved| saved != value)
                {
                    return Err(bad());
                }
            }
            if r.body().len() > total - from {
                return Err(bad());
            }
            let mut older = false;
            for (i, block) in r.body().chunks(BLOCK_WIRE).enumerate() {
                let at = (from / BLOCK_WIRE + i) * slots::BLOCK;
                let expected = (size - at).min(slots::BLOCK);
                let Some((actual, payload)) = block.split_first_chunk::<8>() else {
                    break;
                };
                if *actual != tag {
                    older = i == 0 && (0..frame.seq).contains(&i64::from_be_bytes(*actual));
                    if older {
                        break;
                    }
                    return Err(bad());
                }
                if payload.len() < expected {
                    break;
                }
                if at == data.len() {
                    data.extend_from_slice(payload);
                }
            }
            if data.len() == size {
                return Ok(data.into());
            }
            if data.len() > start && etag.is_none() {
                etag = response_tag.cloned();
            }
            if older {
                if stale {
                    break;
                }
                stale = true;
            } else if attempt != 0
                && data.len() == start
                && previous_start.is_none_or(|previous| start <= previous)
            {
                break;
            }
            stale &= data.len() == start;
            previous_start = Some(start);
        }
        Err(bad())
    }

    async fn confirmed(
        &self,
        binding: &Binding<'_>,
        metadata: &Value,
        media: Option<(&[u8], Option<i64>)>,
    ) -> Result<bool> {
        let f = self.read_slot(binding, true).await?;
        if let Some(owner) = metadata["properties"][CLAIM].as_str() {
            if f.properties.owner.as_deref() != Some(owner) {
                return Err(TransportError::HttpStatus(409));
            }
            return Ok(true);
        }
        if f.description != metadata["description"].as_str().unwrap_or_default() {
            return Ok(false);
        }
        // A media announcement has no sequence-bearing description.
        if let Some((expected, None)) = media {
            return Ok(self.media(binding.id, expected.len()).await? == expected);
        }
        Ok(true)
    }

    // Only the first generation creates an ID. A later PATCH is legal only
    // after our own successful create (including the admission fence).
    async fn write(
        &self,
        binding: &Binding<'_>,
        create: bool,
        metadata: Value,
        media: Option<(&[u8], Option<i64>)>,
    ) -> Result<()> {
        self.write_with_receipt(binding, create, metadata, media, None)
            .await
    }

    async fn write_with_receipt(
        &self,
        binding: &Binding<'_>,
        create: bool,
        mut metadata: Value,
        media: Option<(&[u8], Option<i64>)>,
        receipt: Option<(&Session, i64)>,
    ) -> Result<()> {
        let (method, path) = if create {
            metadata["id"] = json!(binding.id);
            metadata["name"] = json!(binding.name);
            metadata["parents"] = json!([self.folder]);
            metadata["mimeType"] = json!("application/octet-stream");
            (Method::POST, String::new())
        } else {
            (Method::PATCH, format!("/{}", binding.id))
        };
        let md = metadata.to_string();
        let path = format!("{path}?fields=id&supportsAllDrives=true");
        let (url, typ, body) = if let Some((bytes, seq)) = media {
            let (typ, body) = multipart(md.as_bytes(), bytes, seq)?;
            (format!("{UPLOAD}{path}&uploadType=multipart"), typ, body)
        } else {
            (
                format!("{FILES}{path}"),
                "application/json".to_owned(),
                Bytes::from(md),
            )
        };
        let req = Request::builder()
            .method(method)
            .uri(url)
            .header(CONTENT_TYPE, typ)
            .body(body)
            .map_err(|_| invalid_data("invalid Drive file request"))?;
        let mut result = if binding.name.ends_with("~w") {
            self.api.priority(req.clone(), 4096).await
        } else {
            self.api.request(req.clone(), 4096).await
        };
        if create && matches!(result, Err(TransportError::HttpStatus(500 | 502..=504))) {
            // A generated ID fences a single retry of a failed create.
            sleep(service::backoff(0)).await;
            result = self.api.attempt(req, 4096, None, 1).await;
        }
        let error = match result {
            Ok(r) if decode::<File>(r.body()).is_ok_and(|f| f.id == binding.id) => return Ok(()),
            Ok(_) => invalid_data("unexpected Drive ID in write response"),
            Err(e @ TransportError::HttpStatus(400 | 401 | 403 | 413)) => return Err(e),
            Err(e) => e,
        };
        // A lost mutation reply may precede visibility of the new generation.
        // Probe with GETs only; replaying a PATCH could overwrite the next lap.
        let verify = async {
            let mut attempt = 0;
            loop {
                match self.confirmed(binding, &metadata, media).await {
                    Ok(true) => return Ok(()),
                    Ok(false) | Err(TransportError::HttpStatus(404)) => (),
                    Err(e) if retry_probe(&e) => (),
                    Err(e) => return Err(e),
                }
                sleep(service::backoff(attempt).min(Duration::from_secs(2))).await;
                attempt += 1;
            }
        };
        let received = async {
            if let Some((session, seq)) = receipt {
                session.confirm_write(seq).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        timeout(RECONNECT_GRACE, async {
            tokio::select! {
                biased;
                () = received => Ok(()),
                result = verify => result,
            }
        })
        .await
        .unwrap_or(Err(error))
    }

    pub(super) async fn announce(
        self: &Arc<Self>,
        id: &str,
        name: &str,
        depth: usize,
    ) -> Result<Session> {
        #[derive(Deserialize)]
        struct Batch {
            ids: Vec<String>,
        }
        let depth = depth.max(2);
        let count = 2 * (depth + 1) + 1;
        let req = get(format!(
            "{FILES}/generateIds?count={count}&space={}&fields=ids",
            self.space
        ))?;
        let Batch { mut ids } = decode(self.api.request(req, 256 << 10).await?.body())?;
        let bad = || invalid_data("invalid Drive generated ID batch");
        if ids.len() != count
            || ids.iter().any(|v| !slots::valid_id(v))
            || ids.iter().collect::<HashSet<_>>().len() != count
        {
            return Err(bad());
        }
        let announcement = ids.pop().ok_or_else(bad)?;
        let table = |mut slots: Vec<String>| -> Result<Table> {
            Ok(Table {
                watermark: slots.pop().ok_or_else(bad)?,
                slots,
            })
        };
        let down = table(ids.split_off(depth + 1))?;
        let ring = Ring {
            up: table(ids)?,
            down,
            first: Vec::new(),
        };
        let raw = json!({"u":ring.up, "d":ring.down, "lazy":true}).to_string();
        let (md, media) = if raw.len() <= INLINE_RING {
            (json!({"description": BASE64.encode(raw.as_bytes())}), None)
        } else {
            (json!({}), Some((raw.as_bytes(), None)))
        };
        let binding = Binding {
            id: &announcement,
            name: name.replace('/', "~"),
            parent: None,
        };
        timeout(RETENTION, self.write(&binding, true, md, media))
            .await
            .map_err(|_| TransportError::TimedOut(RETENTION))??;
        Ok(Session::new(self.session(), id, ring, None))
    }

    pub(super) async fn admit(
        self: &Arc<Self>,
        id: &str,
        entry: &Listed,
    ) -> Result<Option<Session>> {
        let file = &entry.file;
        let raw = if file.description.is_empty() {
            self.media(&file.id, META).await?
        } else {
            let Ok(raw) = BASE64.decode(file.description.as_bytes()) else {
                return Ok(None);
            };
            raw.into()
        };
        let Some(ring) = Ring::decode(&raw) else {
            return Ok(None);
        };
        let parent = match self.folder.as_str() {
            APP_DATA
                if file.parents.len() == 1
                    && slots::valid_id(&file.parents[0])
                    && !matches!(file.parents[0].as_str(), APP_DATA | "root") =>
            {
                file.parents[0].clone()
            }
            "root" | APP_DATA => {
                let req = get(format!(
                    "{FILES}/{}?fields=id&supportsAllDrives=true",
                    self.folder
                ))?;
                let f: File = decode(self.api.request(req, MAX_HEADER).await?.body())?;
                if !slots::valid_id(&f.id) {
                    return Err(invalid_data("missing Drive folder ID"));
                }
                f.id
            }
            _ => self.folder.clone(),
        };
        // A stale listing cannot admit the same ring twice: only one
        // listener can create the last downlink slot with its own owner.
        let last = ring.down.slots.len() - 1;
        let binding = Binding {
            id: &ring.down.slots[last],
            name: format!("streams~{id}~s2c~s{last}"),
            parent: Some(&parent),
        };
        let md = json!({"properties":{(CLAIM): self.claimant}});
        self.write(&binding, true, md, None).await?;
        Ok(Some(Session::new(self.session(), id, ring, Some(parent))))
    }
}
