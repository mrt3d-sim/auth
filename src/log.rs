//! Log lines in the shape all services share (ADR 0012), and the request id on them.

use std::{
    fmt,
    hash::{BuildHasher, Hasher, RandomState},
};

use axum::{
    extract::Request,
    http::{HeaderName, HeaderValue},
    middleware::Next,
    response::Response,
};
use serde_json::{Map, Value};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tracing::{
    Event, Subscriber,
    field::{Field, Visit},
};
use tracing_subscriber::{
    fmt::{FmtContext, FormatEvent, FormatFields, format::Writer},
    registry::LookupSpan,
};

const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

tokio::task_local! {
    static REQUEST_ID: String;
}

/// Middleware for browsers: a new id, whatever the request says, because the audit log keeps it.
pub async fn own_request_id(request: Request, next: Next) -> Response {
    with_id(new_request_id(), request, next).await
}

/// Middleware for `cms`: keeps a valid `X-Request-ID` or makes one.
pub async fn given_request_id(request: Request, next: Next) -> Response {
    let id = request
        .headers()
        .get(X_REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .filter(|v| is_request_id(v))
        .map_or_else(new_request_id, str::to_owned);
    with_id(id, request, next).await
}

/// Logs with the id and returns it.
async fn with_id(id: String, request: Request, next: Next) -> Response {
    let header = HeaderValue::from_str(&id).expect("a request id is plain ASCII");
    let mut response = REQUEST_ID.scope(id, next.run(request)).await;
    response.headers_mut().insert(X_REQUEST_ID, header);
    response
}

/// Goes on with the work after the answer, under the same request id.
pub fn spawn(work: impl Future<Output = ()> + Send + 'static) {
    match current_request_id() {
        Some(id) => tokio::spawn(REQUEST_ID.scope(id, work)),
        None => tokio::spawn(work),
    };
}

/// The id of the request that is being answered; none on the command line.
pub fn current_request_id() -> Option<String> {
    REQUEST_ID.try_with(String::clone).ok()
}

fn is_request_id(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// The keys of `RandomState` are random per process and differ per call; an id to search logs by needs no more.
pub fn new_request_id() -> String {
    format!("{:016x}", RandomState::new().build_hasher().finish())
}

/// One flat JSON object per line. The JSON format of tracing-subscriber cannot rename its fields.
pub struct JsonLines;

impl<S, N> FormatEvent<S, N> for JsonLines
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        // It repeats its trouble at every try; `events` says it once.
        if event.metadata().target().starts_with("lapin") {
            return Ok(());
        }
        let mut line = Line(Map::new());
        event.record(&mut line);
        let Line(mut fields) = line;
        // After the event's own fields, so that none of them can replace a shared one.
        let now = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .map_err(|_| fmt::Error)?;
        fields.insert("ts".into(), now.into());
        fields.insert("level".into(), event.metadata().level().as_str().into());
        fields.insert("service".into(), "auth".into());
        let _ = REQUEST_ID.try_with(|id| fields.insert("request_id".into(), id.as_str().into()));
        writeln!(writer, "{}", Value::Object(fields))
    }
}

struct Line(Map<String, Value>);

impl Line {
    fn insert(&mut self, field: &Field, value: Value) {
        let name = match field.name() {
            "message" => "msg",
            "error" => "err",
            name => name,
        };
        self.0.insert(name.into(), value);
    }
}

impl Visit for Line {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.insert(field, format!("{value:?}").into());
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.insert(field, value.into());
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.insert(field, value.into());
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.insert(field, value.into());
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.insert(field, value.into());
    }
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.insert(field, value.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_ids() {
        for valid in ["a", "A-z.0_9", &"x".repeat(64), &new_request_id()] {
            assert!(is_request_id(valid), "{valid}");
        }
        for invalid in ["", "a b", "a\"b", "é", &"x".repeat(65)] {
            assert!(!is_request_id(invalid), "{invalid}");
        }
        assert_ne!(new_request_id(), new_request_id());
    }
}
