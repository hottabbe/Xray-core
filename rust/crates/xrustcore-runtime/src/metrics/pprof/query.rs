use http::{Method, Request, header};
use http_body_util::{BodyExt, Limited};
use hyper::body::{Bytes, Incoming};
use std::time::Duration;

const MAX_BODY_BYTES: usize = 64 * 1024;
const NANOS_PER_SECOND: i64 = 1_000_000_000;

#[derive(Default)]
pub(super) struct Query {
    pub(super) seconds: String,
    pub(super) debug: i64,
}

impl Query {
    pub(super) async fn read(request: Request<Incoming>) -> Self {
        let is_form = matches!(
            *request.method(),
            Method::POST | Method::PUT | Method::PATCH
        ) && request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value.split(';').next().is_some_and(|kind| {
                    kind.trim()
                        .eq_ignore_ascii_case("application/x-www-form-urlencoded")
                })
            });
        let (parts, body) = request.into_parts();
        let body = body_bytes(body).await;
        let form = if is_form { body.as_ref() } else { &[] };
        let query = parts.uri.query().unwrap_or_default().as_bytes();
        let mut seconds = None;
        let mut debug = None;
        for field in form
            .split(|&byte| byte == b'&')
            .chain(query.split(|&byte| byte == b'&'))
        {
            // Go rejects individual fields with malformed escapes or raw semicolons.
            if field.contains(&b';') || !valid_escapes(field) {
                continue;
            }
            if let Some((key, value)) = url::form_urlencoded::parse(field).next() {
                match key.as_ref() {
                    "seconds" if seconds.is_none() => seconds = Some(value.into_owned()),
                    "debug" if debug.is_none() => debug = Some(go_debug(&value)),
                    _ => {}
                }
            }
        }
        Self {
            seconds: seconds.unwrap_or_default(),
            debug: debug.unwrap_or_default(),
        }
    }

    pub(super) fn cpu_duration(&self) -> Duration {
        integer_duration(
            self.seconds
                .parse()
                .ok()
                .filter(|&value| value > 0)
                .unwrap_or(30),
        )
    }

    pub(super) fn trace_duration(&self) -> Duration {
        let seconds = go_float(&self.seconds)
            .filter(|&value| value.is_nan() || value > 0.0)
            .unwrap_or(1.0);
        let nanos = seconds * NANOS_PER_SECOND as f64;
        // Go on Linux/amd64 converts NaN and overflowing floats to MinInt64.
        if !nanos.is_finite() || nanos >= i64::MAX as f64 {
            Duration::ZERO
        } else {
            Duration::from_nanos(nanos as u64)
        }
    }

    pub(super) fn delta_duration(&self) -> Result<Option<Duration>, &'static str> {
        if self.seconds.is_empty() {
            return Ok(None);
        }
        let seconds = self
            .seconds
            .parse()
            .ok()
            .filter(|&value| value > 0)
            .ok_or("invalid value for \"seconds\" - must be a positive integer")?;
        if self.debug != 0 {
            return Err("seconds and debug params are incompatible");
        }
        Ok(Some(integer_duration(seconds)))
    }
}

pub(super) async fn body_bytes(body: Incoming) -> Bytes {
    let body = Limited::new(body, MAX_BODY_BYTES);
    tokio::time::timeout(super::super::HEADER_TIMEOUT, body.collect())
        .await
        .ok()
        .and_then(Result::ok)
        .map(|body| body.to_bytes())
        .unwrap_or_default()
}

fn valid_escapes(mut value: &[u8]) -> bool {
    while let Some(index) = value.iter().position(|&byte| byte == b'%') {
        let Some([a, b, tail @ ..]) = value.get(index + 1..) else {
            return false;
        };
        if !a.is_ascii_hexdigit() || !b.is_ascii_hexdigit() {
            return false;
        }
        value = tail;
    }
    true
}

fn integer_duration(seconds: i64) -> Duration {
    Duration::from_nanos(seconds.wrapping_mul(NANOS_PER_SECOND).max(0) as u64)
}

fn go_debug(value: &str) -> i64 {
    match value.parse::<isize>() {
        Ok(value) => value as i64,
        Err(error) => {
            use std::num::IntErrorKind;
            match error.kind() {
                IntErrorKind::PosOverflow => isize::MAX as i64,
                IntErrorKind::NegOverflow => isize::MIN as i64,
                _ => 0,
            }
        }
    }
}

fn go_float(value: &str) -> Option<f64> {
    let unsigned = value.strip_prefix(['+', '-']).unwrap_or(value);
    if unsigned.starts_with(['+', '-']) {
        return None;
    }
    let unsigned = unsigned.to_ascii_lowercase();
    let negative = value.starts_with('-');
    let sign = if negative { -1.0 } else { 1.0 };
    match unsigned.as_str() {
        "nan" => return (value.len() == 3).then_some(f64::NAN),
        "inf" | "infinity" => return Some(sign * f64::INFINITY),
        _ => {}
    }

    let number = if let Some(hex) = unsigned.strip_prefix("0x") {
        let (mantissa, exponent) = hex.strip_prefix('_').unwrap_or(hex).split_once('p')?;
        let mantissa = without_separators(mantissa, u8::is_ascii_hexdigit)?;
        let exponent = without_separators(exponent, u8::is_ascii_digit)?
            .parse::<i32>()
            .ok()?;
        let (before, after) = mantissa.split_once('.').unwrap_or((&mantissa, ""));
        if before.is_empty() && after.is_empty() {
            return None;
        }
        let mut fraction = 0.0;
        for byte in after.bytes().rev() {
            fraction = (fraction + f64::from(char::from(byte).to_digit(16)?)) / 16.0;
        }
        let mut whole = 0.0;
        for byte in before.bytes() {
            whole = whole * 16.0 + f64::from(char::from(byte).to_digit(16)?);
        }
        (whole + fraction) * 2.0_f64.powi(exponent)
    } else {
        without_separators(&unsigned, u8::is_ascii_digit)?
            .parse::<f64>()
            .ok()?
    };
    number.is_finite().then_some(sign * number)
}

fn without_separators(value: &str, digit: fn(&u8) -> bool) -> Option<String> {
    let bytes = value.as_bytes();
    for (index, _) in value.match_indices('_') {
        if index == 0 || !digit(&bytes[index - 1]) || !bytes.get(index + 1).is_some_and(digit) {
            return None;
        }
    }
    Some(value.replace('_', ""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_cpu_and_trace_defaults_and_duration_overflows() {
        let query = |seconds: &str| Query {
            seconds: seconds.into(),
            ..Query::default()
        };
        for value in ["", "-1", "0", "0.5", "9223372036854775808"] {
            assert_eq!(query(value).cpu_duration(), Duration::from_secs(30));
        }
        assert_eq!(query("+1").cpu_duration(), Duration::from_secs(1));
        assert_eq!(query("9223372036854775807").cpu_duration(), Duration::ZERO);
        for value in ["", "-1", "0", "1e309", "1e_1", "++2", "--2"] {
            assert_eq!(query(value).trace_duration(), Duration::from_secs(1));
        }
        for value in [".25", "0x1p-2", "0.2_5"] {
            assert_eq!(query(value).trace_duration(), Duration::from_millis(250));
        }
        for value in ["NaN", "Inf", "9223372036854775807"] {
            assert_eq!(query(value).trace_duration(), Duration::ZERO);
        }
    }
}
