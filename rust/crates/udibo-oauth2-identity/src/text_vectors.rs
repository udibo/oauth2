//! `conformance/vectors/text.json`: the identifier and email folding rows.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use futures_executor::block_on;
use serde_json::Value;

use crate::error::IdentityError;
use crate::identifier::{IdentifierLookups, create_identifier_resolver};
use crate::otp::otp_rate_key;

fn load() -> Value {
    let path = format!(
        "{}/../../../conformance/vectors/text.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn text(case: &Value, key: &str) -> String {
    case[key].as_str().unwrap().to_owned()
}

type Seen = Arc<Mutex<Vec<(&'static str, String)>>>;

struct Recorder(Seen);

impl Recorder {
    fn record(&self, kind: &'static str, value: &str) -> Result<Option<()>, IdentityError> {
        self.0.lock().unwrap().push((kind, value.to_owned()));
        Ok(None)
    }
}

#[async_trait]
impl IdentifierLookups for Recorder {
    type User = ();

    async fn email(&self, email: &str) -> Result<Option<()>, IdentityError> {
        self.record("email", email)
    }

    async fn username(&self, username: &str) -> Result<Option<()>, IdentityError> {
        self.record("username", username)
    }

    async fn phone(&self, phone: &str) -> Result<Option<()>, IdentityError> {
        self.record("phone", phone)
    }
}

#[test]
fn identifiers() {
    let file = load();
    let cases = file["identifiers"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let seen = Seen::default();
        let resolver = create_identifier_resolver(Recorder(Arc::clone(&seen)));
        block_on(resolver.resolve(&text(case, "input"))).unwrap();
        let kind = text(case, "kind");
        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            seen,
            vec![(kind.as_str(), text(case, "value"))],
            "{}",
            text(case, "name")
        );
    }
}

#[test]
fn email_fold() {
    let file = load();
    let cases = file["emailFold"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        assert_eq!(
            otp_rate_key("sign-in", &text(case, "input")),
            format!("otp:sign-in:{}", text(case, "output")),
            "{}",
            text(case, "name")
        );
    }
}
