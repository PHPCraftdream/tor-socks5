//! Log-hygiene tests for the batch fetch's error reporting: the `warn!` in
//! `collect_fetch_results` must carry only log-safe fields (label, error
//! class, bare HTTP status) and must never echo `FetchError`'s `Display`,
//! which can embed the source URL including its query credentials.

use std::fmt;
use std::sync::{Arc, Mutex};

use tokio::task::JoinHandle;
use tracing::field::{Field, Visit};
use tracing::subscriber::with_default;
use tracing::{span, Event, Metadata, Subscriber};

use super::collect_fetch_results;
use crate::error::FetchError;

/// A minimal subscriber that renders every event's fields into one string.
/// Hand-rolled because `tracing-subscriber` is not a dev-dependency of this
/// crate (and must not be added): the `tracing` facade alone is enough.
struct CaptureSubscriber(Arc<Mutex<String>>);

struct FieldWriter(Arc<Mutex<String>>);

impl Visit for FieldWriter {
    fn record_str(&mut self, field: &Field, value: &str) {
        let mut buf = self.0.lock().unwrap();
        buf.push_str(field.name());
        buf.push('=');
        buf.push_str(value);
        buf.push(' ');
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let rendered = format!("{value:?}");
        let mut buf = self.0.lock().unwrap();
        buf.push_str(field.name());
        buf.push('=');
        buf.push_str(&rendered);
        buf.push(' ');
    }
}

impl Subscriber for CaptureSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }

    fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}

    fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut writer = FieldWriter(Arc::clone(&self.0));
        event.record(&mut writer);
    }

    fn enter(&self, _span: &span::Id) {}
    fn exit(&self, _span: &span::Id) {}
}

fn run_under_capture(cases: Vec<(&str, Result<String, FetchError>)>) -> (String, usize) {
    let captured = Arc::new(Mutex::new(String::new()));
    let subscriber = CaptureSubscriber(Arc::clone(&captured));
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("test runtime");
    let outcomes = with_default(subscriber, || {
        rt.block_on(async move {
            let handles: Vec<_> = cases.into_iter().map(|(l, r)| handle(l, r)).collect();
            collect_fetch_results(handles).await
        })
    });
    let logged = captured.lock().unwrap().clone();
    (logged, outcomes.1.len())
}

fn handle(
    label: &str,
    result: Result<String, FetchError>,
) -> JoinHandle<(String, Result<String, FetchError>)> {
    let label = label.to_owned();
    tokio::spawn(async move { (label, result) })
}

#[test]
fn non200_error_logs_class_and_status_without_url_material() {
    // `Non200` carries the numeric status, which is log-safe; the secret is
    // never part of this variant, but the assertion below pins that the log
    // line cannot leak it anyway.
    let error = FetchError::Non200(503);
    assert_eq!(error.http_status(), Some(503));
    let (logged, outcome_count) = run_under_capture(vec![("secret-source", Err(error))]);
    assert_eq!(outcome_count, 1);
    assert!(
        logged.contains("error_class=non_200"),
        "must log error_class=non_200, got: {logged}"
    );
    assert!(
        logged.contains("http_status=503"),
        "must log the bare HTTP status, got: {logged}"
    );
    assert!(
        logged.contains("label=secret-source"),
        "must log the source label, got: {logged}"
    );
    assert!(
        !logged.contains("secret.invalid"),
        "must never log the source URL, got: {logged}"
    );
    assert!(!logged.contains("https://secret.invalid/path"));
}

#[test]
fn http_error_control_logs_class_only_with_no_status() {
    // Control: the same secret in a variant whose payload *is* the Display
    // string. Only the variant class may reach the log; no status either.
    let error = FetchError::Http("https://secret.invalid/path".to_owned());
    assert_eq!(error.http_status(), None);
    assert_eq!(error.error_class(), "http");
    let (logged, _) = run_under_capture(vec![("control-source", Err(error))]);

    assert!(
        logged.contains("error_class=http"),
        "must log error_class=http, got: {logged}"
    );
    assert!(
        !logged.contains("secret.invalid"),
        "must never log the Display payload, got: {logged}"
    );
    // `tracing` records an `Option` field's `None` by omitting the field
    // entirely, so the log must carry no http_status at all.
    assert!(
        !logged.contains("http_status"),
        "Http carries no status; the field must be absent, got: {logged}"
    );
}

#[tokio::test]
async fn collect_fetch_results_keeps_first_5000_lines_per_source() {
    let body = (1..=5_001)
        .map(|port| format!("192.0.2.1:{port}\n"))
        .collect();
    let handles = vec![
        handle("large", Ok(body)),
        handle("next", Ok("192.0.2.2:5002".to_owned())),
    ];
    let (merged, outcomes) = collect_fetch_results(handles).await;

    assert_eq!(outcomes.len(), 2);
    assert_eq!(outcomes[0].bridges_extracted, 5_000);
    let retained = outcomes[0].bridges.iter().map(|b| b.addr.port());
    assert!(retained.eq(1..=5_000));
    assert_eq!(outcomes[1].bridges_extracted, 1);
    let ports = merged.iter().map(|b| b.addr.port());
    assert!(ports.eq((1..=5_000).chain([5_002])));
}
