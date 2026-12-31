//! Remote HTTP(S) and Unix-socket configuration sources.

use std::{io, thread, time::Duration};

use http::{HeaderMap, Method, StatusCode};
use xrustcore_util::{
    http::{BodyLimit, HttpClient, parse_url, split_unix_url, without_credentials},
    input::CONFIG_LIMIT,
};

use crate::error::ConfigError;
use crate::source::is_remote_source;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const DEPRECATED_UNIX_PREFIX: &str = "http+unix://";

/// Read a remote config without interpreting its contents. Accepts HTTP(S)
/// URLs and the Unix endpoint spellings recognized by Go's confloader.
pub fn fetch_remote_config(source: &str) -> Result<Vec<u8>, ConfigError> {
    let target = if let Some(raw) = source.strip_prefix(DEPRECATED_UNIX_PREFIX) {
        let mut canonical = raw.to_owned();
        if let Some(index) = canonical.find(".sock/") {
            canonical.insert(index + 5, ':');
        }
        canonical
    } else {
        source.to_owned()
    };
    fetch_sync(&target).map_err(|message| ConfigError::Remote {
        origin: source.to_owned(),
        message,
    })
}

pub(crate) fn remote_source(source: &str) -> bool {
    source.starts_with(DEPRECATED_UNIX_PREFIX) || is_remote_source(source)
}

fn fetch_sync(target: &str) -> Result<Vec<u8>, String> {
    let fetch = || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?;
        let result = runtime.block_on(fetch(target, REQUEST_TIMEOUT));
        // OS resolver calls can still be active on blocking threads after the
        // HTTP deadline. Do not wait for them before returning to the caller.
        runtime.shutdown_background();
        result
    };
    if tokio::runtime::Handle::try_current().is_ok() {
        thread::scope(|scope| {
            thread::Builder::new()
                .spawn_scoped(scope, fetch)
                .map_err(|error| error.to_string())?
                .join()
                .map_err(|_| "remote config loader thread failed".to_owned())?
        })
    } else {
        fetch()
    }
}

async fn fetch(target: &str, timeout: Duration) -> Result<Vec<u8>, String> {
    let (http_url, socket) = split_unix_url(target);
    let url = match parse_url(&http_url) {
        Ok(url) => url,
        Err(error)
            if error
                .get_ref()
                .and_then(|error| error.downcast_ref::<url::ParseError>())
                == Some(&url::ParseError::RelativeUrlWithoutBase) =>
        {
            return Err(format!(
                "failed to dial to {target} > Get {http_url:?}: unsupported protocol scheme \"\""
            ));
        }
        Err(error) => return Err(format!("invalid URL: {target} > {error}")),
    };
    let display = without_credentials(&url);
    let client = HttpClient::new(timeout, socket);
    let response = client
        .send(url, Method::GET, HeaderMap::new(), None, true)
        .await
        .map_err(|error| {
            let detail = timeout_detail(&error, "Client.Timeout exceeded while awaiting headers");
            format!(
                "failed to dial to {target} > Get {display:?}: {detail}",
                display = display.as_str()
            )
        })?;
    if response.status() != StatusCode::OK {
        return Err(format!(
            "unexpected HTTP status code: {}",
            response.status().as_u16()
        ));
    }
    response
        .read(BodyLimit::Reject(CONFIG_LIMIT))
        .await
        .map_err(|error| {
            let detail = timeout_detail(
                &error,
                "Client.Timeout or context cancellation while reading body",
            );
            format!("failed to read HTTP response > {detail}")
        })
}

fn timeout_detail(error: &io::Error, detail: &str) -> String {
    if error.kind() == io::ErrorKind::TimedOut {
        return format!("context deadline exceeded ({detail})");
    }
    error.to_string()
}
