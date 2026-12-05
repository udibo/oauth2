use std::sync::Mutex;

use futures_executor::block_on;

use super::*;

const PASSWORD: &str = "correct horse battery staple";

type Reply = Box<dyn Fn() -> Result<http::Response<Bytes>, HttpError> + Send + Sync>;

struct Fake {
    reply: Reply,
    sent: Mutex<Vec<(String, Option<String>, HttpLimits)>>,
}

impl Fake {
    fn new(
        reply: impl Fn() -> Result<http::Response<Bytes>, HttpError> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            reply: Box::new(reply),
            sent: Mutex::default(),
        })
    }

    fn range(lines: Vec<String>) -> Arc<Self> {
        let body = lines.join("\r\n");
        Self::new(move || Ok(response(200, body.clone())))
    }
}

fn response(status: u16, body: impl Into<Bytes>) -> http::Response<Bytes> {
    let mut response = http::Response::new(body.into());
    *response.status_mut() = http::StatusCode::from_u16(status).unwrap();
    response
}

#[async_trait]
impl HttpClient for Fake {
    async fn send(
        &self,
        request: http::Request<Bytes>,
        limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        self.sent.lock().unwrap().push((
            request.uri().to_string(),
            request
                .headers()
                .get("Add-Padding")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned),
            limits,
        ));
        (self.reply)()
    }
}

#[derive(Default)]
struct Events(Mutex<Vec<IdentityEvent>>);

#[async_trait]
impl IdentityEventHook for Events {
    async fn on_event(&self, event: &IdentityEvent) -> Result<(), IdentityError> {
        self.0.lock().unwrap().push(event.clone());
        Ok(())
    }
}

struct Failing;

#[async_trait]
impl IdentityEventHook for Failing {
    async fn on_event(&self, _event: &IdentityEvent) -> Result<(), IdentityError> {
        Err(IdentityError::unexpected(HttpError::Timeout))
    }
}

fn suffix() -> String {
    sha1_hex(PASSWORD)[5..].to_owned()
}

fn validate(validator: &BreachedPasswordValidator, password: &str) -> Option<String> {
    block_on(validator.validate(password)).unwrap()
}

fn unavailable(events: &Events) -> (bool, String) {
    let events = events.0.lock().unwrap();
    assert_eq!(events.len(), 1);
    match &events[0] {
        IdentityEvent::PasswordPolicyCheckUnavailable {
            validator,
            failed_open,
            error,
        } => {
            assert_eq!(validator, "breached_password");
            (*failed_open, error.clone())
        }
        other => panic!("unexpected event {other:?}"),
    }
}

#[test]
fn hashes_with_uppercase_sha1() {
    assert_eq!(
        sha1_hex("password"),
        "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
    );
}

#[test]
fn rejects_a_password_whose_suffix_appears_in_the_range() {
    let http = Fake::range(vec![
        "0018A45C4D1DEF81644B54AB7F969B88D65:1".to_owned(),
        format!("{}:3", suffix()),
    ]);
    let validator = BreachedPasswordValidator::new(http.clone());
    assert_eq!(
        validate(&validator, PASSWORD).as_deref(),
        Some(BREACHED_MESSAGE)
    );
    let sent = http.sent.lock().unwrap();
    let hash = sha1_hex(PASSWORD);
    assert_eq!(
        sent[0].0,
        format!("https://api.pwnedpasswords.com/range/{}", &hash[..5])
    );
    assert_eq!(sent[0].1.as_deref(), Some("true"));
    assert_eq!(
        sent[0].2,
        HttpLimits::new(Duration::from_secs(3), 1024 * 1024)
    );
}

#[test]
fn allows_a_password_not_in_the_range() {
    let validator = BreachedPasswordValidator::new(Fake::range(vec![
        "0018A45C4D1DEF81644B54AB7F969B88D65:1".to_owned(),
    ]));
    assert_eq!(validate(&validator, PASSWORD), None);
}

#[test]
fn honors_the_breach_count_threshold() {
    let http = Fake::range(vec![format!("{}:3", suffix())]);
    assert_eq!(
        validate(
            &BreachedPasswordValidator::new(http.clone()).with_threshold(4),
            PASSWORD
        ),
        None
    );
    assert!(
        validate(
            &BreachedPasswordValidator::new(http).with_threshold(3),
            PASSWORD
        )
        .is_some()
    );
}

#[test]
fn ignores_padding_lines_and_unparsable_counts() {
    for (count, breached) in [
        ("0", false),
        ("", false),
        ("x3", false),
        ("inf", false),
        ("Infinity", true),
        (" 7 ", true),
        ("1e2", true),
    ] {
        let validator =
            BreachedPasswordValidator::new(Fake::range(vec![format!("{}:{count}", suffix())]));
        assert_eq!(
            validate(&validator, PASSWORD).is_some(),
            breached,
            "count {count:?}"
        );
    }
}

#[test]
fn fails_open_on_transport_errors_by_default() {
    let validator = BreachedPasswordValidator::new(Fake::new(|| {
        Err(HttpError::Refused {
            reason: "offline".to_owned(),
        })
    }));
    assert_eq!(validate(&validator, PASSWORD), None);
}

#[test]
fn fails_closed_when_configured() {
    let validator =
        BreachedPasswordValidator::new(Fake::new(|| Err(HttpError::Timeout))).with_fail_open(false);
    assert_eq!(
        validate(&validator, PASSWORD).as_deref(),
        Some(UNAVAILABLE_MESSAGE)
    );
}

#[test]
fn reports_a_non_2xx_range_response_as_check_unavailable() {
    for status in [302, 404, 503] {
        let events = Arc::new(Events::default());
        let validator =
            BreachedPasswordValidator::new(Fake::new(move || Ok(response(status, "nope"))))
                .with_event_hook(events.clone());
        assert_eq!(validate(&validator, PASSWORD), None);
        assert_eq!(
            unavailable(&events),
            (true, format!("range API responded {status}"))
        );
    }
}

#[test]
fn reports_a_timeout_and_failed_open_false_when_rejected_instead() {
    let events = Arc::new(Events::default());
    let validator = BreachedPasswordValidator::new(Fake::new(|| Err(HttpError::Timeout)))
        .with_fail_open(false)
        .with_event_hook(events.clone());
    assert!(validate(&validator, PASSWORD).is_some());
    assert_eq!(
        unavailable(&events),
        (false, "request timed out".to_owned())
    );
}

#[test]
fn emits_nothing_when_the_lookup_succeeds() {
    let events = Arc::new(Events::default());
    let validator =
        BreachedPasswordValidator::new(Fake::range(vec![])).with_event_hook(events.clone());
    assert_eq!(validate(&validator, PASSWORD), None);
    assert!(events.0.lock().unwrap().is_empty());
}

#[test]
fn keeps_the_password_decision_when_the_hook_itself_fails() {
    let validator = BreachedPasswordValidator::new(Fake::new(|| Err(HttpError::Timeout)))
        .with_fail_open(false)
        .with_event_hook(Arc::new(Failing));
    assert_eq!(
        validate(&validator, PASSWORD).as_deref(),
        Some(UNAVAILABLE_MESSAGE)
    );
}

#[test]
fn treats_a_response_over_the_cap_as_unavailable() {
    let line = format!("\r\n{}:3", suffix());
    let body = format!("{}{line}", "0".repeat(2048 - line.len()));
    let reply = body.clone();
    let http = Fake::new(move || Ok(response(200, reply.clone())));
    let events = Arc::new(Events::default());
    let capped = BreachedPasswordValidator::new(http.clone())
        .with_fail_open(false)
        .with_max_response_bytes(NonZeroUsize::new(2047).unwrap())
        .with_event_hook(events.clone());
    assert_eq!(
        validate(&capped, PASSWORD).as_deref(),
        Some(UNAVAILABLE_MESSAGE),
        "a client that ignores the limit must not get a larger body read"
    );
    assert_eq!(
        unavailable(&events),
        (false, "range API response exceeded 2047 bytes".to_owned())
    );
    let fits = BreachedPasswordValidator::new(http.clone())
        .with_max_response_bytes(NonZeroUsize::new(2048).unwrap());
    assert_eq!(validate(&fits, PASSWORD).as_deref(), Some(BREACHED_MESSAGE));
    assert_eq!(http.sent.lock().unwrap()[1].2.max_response_bytes, 2048);
}

#[test]
fn names_the_limit_when_the_client_stops_at_the_cap() {
    let events = Arc::new(Events::default());
    let validator = BreachedPasswordValidator::new(Fake::new(|| {
        Err(HttpError::ResponseTooLarge { limit: 1024 * 1024 })
    }))
    .with_event_hook(events.clone());
    assert_eq!(validate(&validator, PASSWORD), None);
    assert_eq!(
        unavailable(&events).1,
        "range API response exceeded 1048576 bytes"
    );
}

#[test]
fn sends_to_the_configured_base_url() {
    let http = Fake::range(vec![]);
    let validator = BreachedPasswordValidator::new(http.clone())
        .with_base_url("https://hibp.internal/range/")
        .with_timeout(Duration::from_millis(500));
    validate(&validator, PASSWORD);
    let sent = http.sent.lock().unwrap();
    assert!(sent[0].0.starts_with("https://hibp.internal/range/"));
    assert_eq!(sent[0].2.timeout, Duration::from_millis(500));
}
