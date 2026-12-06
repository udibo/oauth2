//! Response builders and request readers the tenant's routes share.

use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, COOKIE};
use http::{HeaderMap, HeaderValue, StatusCode};
use serde_json::{Map, Value, json};
use udibo_oauth2::Response;
use udibo_oauth2::crypto::{base64url_decode, base64url_encode, fill_random};

const DEFAULT_PAGE_SIZE: usize = 20;
const MAX_PAGE_SIZE: usize = 100;
const METADATA_MAX_BYTES: usize = 16 * 1024;
const METADATA_MAX_DEPTH: usize = 8;

pub(super) fn json_response(status: StatusCode, body: &Value) -> Response {
    let mut response = http::Response::new(Bytes::from(body.to_string()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

pub(super) fn ok(body: &Value) -> Response {
    json_response(StatusCode::OK, body)
}

pub(super) fn created(body: &Value) -> Response {
    json_response(StatusCode::CREATED, body)
}

pub(super) fn no_content() -> Response {
    let mut response = http::Response::new(Bytes::new());
    *response.status_mut() = StatusCode::NO_CONTENT;
    response
}

/// An RFC 9457 problem with `status`, `detail` and any `extensions`.
pub(super) fn problem_with(status: u16, detail: &str, extensions: Map<String, Value>) -> Response {
    let mut body = Map::new();
    body.insert("status".to_owned(), json!(status));
    body.insert("detail".to_owned(), json!(detail));
    body.extend(extensions);
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = json_response(status, &Value::Object(body));
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    response
}

pub(super) fn problem(status: u16, detail: &str) -> Response {
    problem_with(status, detail, Map::new())
}

pub(super) fn problem_reason(status: u16, detail: &str, reason: &str) -> Response {
    problem_with(status, detail, extension("reason", json!(reason)))
}

pub(super) fn extension(name: &str, value: Value) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert(name.to_owned(), value);
    map
}

pub(super) fn invalid(field: &str, message: &str) -> Response {
    problem_with(
        400,
        message,
        extension("fieldErrors", json!({ field: message })),
    )
}

pub(super) fn not_found() -> Response {
    problem(404, "Not found")
}

pub(super) fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `time` as JavaScript's `toISOString` writes it.
pub(super) fn iso(time: SystemTime) -> String {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = since.as_secs();
    let of_day = seconds % 86_400;
    let (year, month, day) = civil_from_days(seconds / 86_400);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        of_day / 3_600,
        of_day % 3_600 / 60,
        of_day % 60,
        since.subsec_millis()
    )
}

pub(super) fn iso_or_null(time: Option<SystemTime>) -> Value {
    time.map_or(Value::Null, |time| json!(iso(time)))
}

fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    (year_of_era + era * 400 + u64::from(month <= 2), month, day)
}

/// A random version 4 UUID.
pub(super) fn uuid() -> String {
    let mut bytes = [0_u8; 16];
    fill_random(&mut bytes);
    if let Some(byte) = bytes.get_mut(6) {
        *byte = (*byte & 0x0f) | 0x40;
    }
    if let Some(byte) = bytes.get_mut(8) {
        *byte = (*byte & 0x3f) | 0x80;
    }
    let mut out = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// The query string's parameters, in order.
pub(super) fn query(uri: &http::Uri) -> Vec<(String, String)> {
    url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect()
}

pub(super) fn query_get<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// A cursor page over `rows` sorted by `id`, as the tenant's list routes
/// answer.
pub(super) fn page(mut rows: Vec<Value>, params: &[(String, String)]) -> Value {
    let id_of = |row: &Value| {
        row.get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let limit = match query_get(params, "limit") {
        None => DEFAULT_PAGE_SIZE,
        Some(raw) => {
            let parsed = if raw.trim().is_empty() {
                Some(0.0)
            } else {
                raw.trim().parse::<f64>().ok()
            };
            match parsed {
                Some(value) if value.is_finite() => {
                    let floored = value.floor();
                    if floored < 1.0 {
                        1
                    } else if floored > MAX_PAGE_SIZE as f64 {
                        MAX_PAGE_SIZE
                    } else {
                        #[allow(
                            clippy::cast_possible_truncation,
                            clippy::cast_sign_loss,
                            reason = "clamped to 1..=100 above"
                        )]
                        let whole = floored as usize;
                        whole
                    }
                }
                _ => DEFAULT_PAGE_SIZE,
            }
        }
    };
    rows.sort_by_key(id_of);
    let cursor = query_get(params, "cursor").and_then(decode_cursor);
    let (data, has_more): (Vec<Value>, bool) = match &cursor {
        Some((id, previous)) if *previous => {
            let before: Vec<Value> = rows
                .iter()
                .filter(|row| id_of(row) < *id)
                .cloned()
                .collect();
            let start = before.len().saturating_sub(limit);
            let more = before.len() > limit;
            (before.into_iter().skip(start).collect(), more)
        }
        Some((id, _)) => {
            let after: Vec<Value> = rows
                .iter()
                .filter(|row| id_of(row) > *id)
                .cloned()
                .collect();
            let more = after.len() > limit;
            (after.into_iter().take(limit).collect(), more)
        }
        None => {
            let more = rows.len() > limit;
            (rows.iter().take(limit).cloned().collect(), more)
        }
    };
    let (Some(first), Some(last)) = (data.first().map(id_of), data.last().map(id_of)) else {
        return json!({ "data": [], "cursors": { "next": null, "prev": null }, "hasMore": false });
    };
    let prev = rows
        .iter()
        .any(|row| id_of(row) < first)
        .then(|| encode_cursor(&first, "prev"));
    json!({
        "data": data,
        "cursors": { "next": encode_cursor(&last, "next"), "prev": prev },
        "hasMore": has_more,
    })
}

fn encode_cursor(id: &str, direction: &str) -> String {
    base64url_encode(
        json!({ "id": id, "direction": direction })
            .to_string()
            .as_bytes(),
    )
}

fn decode_cursor(value: &str) -> Option<(String, bool)> {
    let bytes = base64url_decode(value).ok()?;
    let cursor: Value = serde_json::from_slice(&bytes).ok()?;
    let id = cursor.get("id")?.as_str()?.to_owned();
    match cursor.get("direction")?.as_str()? {
        "next" => Some((id, false)),
        "prev" => Some((id, true)),
        _ => None,
    }
}

pub(super) fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            (key.trim() == name).then(|| value.trim().to_owned())
        })
}

/// The body as JSON, or `None` when it is empty or not JSON.
pub(super) fn json_body(body: &[u8]) -> Option<Value> {
    if body.is_empty() {
        return None;
    }
    serde_json::from_slice(body).ok()
}

/// Whether the body is empty, blank, or `{}`.
pub(super) fn is_empty_body(body: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    if text.trim().is_empty() {
        return true;
    }
    matches!(serde_json::from_str::<Value>(text), Ok(Value::Object(map)) if map.is_empty())
}

fn depth_of(value: &Value) -> usize {
    match value {
        Value::Object(map) => 1 + map.values().map(depth_of).max().unwrap_or(0),
        Value::Array(list) => 1 + list.iter().map(depth_of).max().unwrap_or(0),
        _ => 0,
    }
}

pub(super) fn metadata_problem(value: &Value) -> Option<String> {
    if !value.is_object() {
        return Some("Metadata must be a JSON object".to_owned());
    }
    if depth_of(value) > METADATA_MAX_DEPTH {
        return Some(format!(
            "Metadata must not nest deeper than {METADATA_MAX_DEPTH} levels"
        ));
    }
    let json = value.to_string();
    if json.len() > METADATA_MAX_BYTES {
        return Some(format!(
            "Metadata must be at most {METADATA_MAX_BYTES} bytes"
        ));
    }
    if json.contains("\\u0000") {
        return Some("Metadata must not contain NUL characters".to_owned());
    }
    None
}

pub(super) fn has_control_character(value: &str) -> bool {
    value.chars().any(char::is_control)
}

pub(super) fn js_length(value: &str) -> usize {
    value.encode_utf16().count()
}

pub(super) fn name_problem(value: Option<&Value>) -> Option<&'static str> {
    match value.and_then(Value::as_str) {
        Some(name) if (1..=100).contains(&js_length(name)) && !has_control_character(name) => None,
        _ => Some("name must be 1 to 100 characters with no control characters"),
    }
}

pub(super) fn is_slug(value: &str) -> bool {
    !value.is_empty()
        && value.split('-').all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
}

pub(super) fn slug_problem(value: Option<&Value>) -> Option<&'static str> {
    match value.and_then(Value::as_str) {
        Some(slug) if js_length(slug) <= 100 && is_slug(slug) => None,
        _ => Some("Must be lowercase letters, numbers and single hyphens"),
    }
}

pub(super) fn is_email(value: &str) -> bool {
    if value.chars().any(char::is_whitespace) {
        return false;
    }
    let mut parts = value.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !local.is_empty()
        && domain
            .char_indices()
            .any(|(index, c)| c == '.' && index > 0 && index + 1 < domain.len())
}
