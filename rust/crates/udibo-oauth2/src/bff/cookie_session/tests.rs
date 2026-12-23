use futures_executor::block_on;
use serde_json::json;

use super::*;

#[derive(Debug)]
struct At(SystemTime);

impl Clock for At {
    fn now(&self) -> SystemTime {
        self.0
    }
}

const SECRET: &str = "a-32-byte-or-longer-random-secret!";

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../conformance/vectors/bff-session-cookie.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn ms(value: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(value)
}

fn store_at(now: SystemTime) -> EncryptedCookieSessionStore {
    EncryptedCookieSessionStore::builder(SECRET)
        .clock(Arc::new(At(now)))
        .build()
        .unwrap()
}

fn sample() -> SessionData {
    session_from_json(&json!({
        "tokens": { "accessToken": "access-1", "tokenType": "Bearer" },
        "refreshToken": "refresh-1",
        "user": { "sub": "u1" },
        "createdAt": 1_800_000_000_000_u64,
        "updatedAt": 1_800_000_000_000_u64,
    }))
    .unwrap()
}

#[test]
fn opens_the_shared_cookie_vectors() {
    let vectors = vectors();
    let store = EncryptedCookieSessionStore::builder(vectors["secret"].as_str().unwrap())
        .key_context(vectors["key_context"].as_str().unwrap())
        .clock(Arc::new(At(ms(vectors["now_ms"].as_u64().unwrap()))))
        .build()
        .unwrap();
    let expected = session_from_json(&vectors["session"]).unwrap();
    for (name, sealed) in vectors["sealed"].as_object().unwrap() {
        let opened = block_on(store.read(sealed.as_str().unwrap())).unwrap();
        assert_eq!(opened.as_ref(), Some(&expected), "{name}");
    }
    let minimal = session_from_json(&vectors["minimal"]).unwrap();
    for (name, sealed) in vectors["sealed_minimal"].as_object().unwrap() {
        let opened = block_on(store.read(sealed.as_str().unwrap())).unwrap();
        assert_eq!(opened.as_ref(), Some(&minimal), "{name}");
    }
}

#[test]
fn writes_the_shape_typescript_reads() {
    let vectors = vectors();
    let session = session_from_json(&vectors["session"]).unwrap();
    assert_eq!(session_to_json(&session), vectors["session"]);
    let minimal = session_from_json(&vectors["minimal"]).unwrap();
    assert_eq!(session_to_json(&minimal), vectors["minimal"]);
}

#[test]
fn reads_integral_floats_and_refuses_fractional_times() {
    assert_eq!(
        from_epoch_ms(&json!(1_800_000_000_000.0)),
        Some(ms(1_800_000_000_000))
    );
    assert_eq!(from_epoch_ms(&json!(1.5)), None);
    assert_eq!(from_epoch_ms(&json!("1800000000000")), None);
    assert_eq!(from_epoch_ms(&json!(1e300)), None);
    assert_eq!(
        from_epoch_ms(&json!(-1000)),
        UNIX_EPOCH.checked_sub(Duration::from_secs(1))
    );
}

#[test]
fn refuses_sessions_of_the_wrong_shape() {
    for value in [
        json!(null),
        json!({ "tokens": { "tokenType": "Bearer" }, "createdAt": 1, "updatedAt": 1 }),
        json!({ "tokens": { "accessToken": "a", "tokenType": "MAC" }, "createdAt": 1, "updatedAt": 1 }),
        json!({ "tokens": { "accessToken": "a", "tokenType": "Bearer" }, "updatedAt": 1 }),
        json!({ "tokens": { "accessToken": "a", "tokenType": "Bearer" }, "createdAt": 1, "updatedAt": 1, "user": "u1" }),
        json!({ "tokens": { "accessToken": "a", "tokenType": "Bearer", "scope": 7 }, "createdAt": 1, "updatedAt": 1 }),
    ] {
        assert_eq!(session_from_json(&value), None, "{value}");
    }
}

#[test]
fn round_trips_and_reseals_on_update() {
    let store = store_at(ms(1_800_000_000_000));
    let first = block_on(store.create(sample())).unwrap();
    assert_eq!(block_on(store.read(&first)).unwrap(), Some(sample()));
    let second = block_on(store.update(&first, sample())).unwrap();
    assert_ne!(first, second);
    block_on(store.destroy(&second)).unwrap();
    assert_eq!(block_on(store.read(&second)).unwrap(), Some(sample()));
}

fn with_id_token(length: usize) -> SessionData {
    let mut data = sample();
    data.tokens.id_token = Some(SecretString::from("i".repeat(length)));
    data.sub = Some("u1".into());
    data.iss = Some("https://auth.example".into());
    data
}

#[test]
fn keeps_an_id_token_that_fits() {
    let store = store_at(ms(1_800_000_000_000));
    let data = with_id_token(900);
    for sealed in [
        block_on(store.create(data.clone())).unwrap(),
        block_on(store.update("previous", data.clone())).unwrap(),
    ] {
        assert_eq!(block_on(store.read(&sealed)).unwrap(), Some(data.clone()));
    }
}

#[test]
fn keeps_the_claims_but_not_an_id_token_that_would_not_fit() {
    let store = store_at(ms(1_800_000_000_000));
    let data = with_id_token(4000);
    for sealed in [
        block_on(store.create(data.clone())).unwrap(),
        block_on(store.update("previous", data.clone())).unwrap(),
    ] {
        assert!(sealed.len() < 1000, "{}", sealed.len());
        let opened = block_on(store.read(&sealed)).unwrap().unwrap();
        assert_eq!(opened.tokens.id_token, None);
        assert_eq!(opened.sub.as_deref(), Some("u1"));
        assert_eq!(opened.iss.as_deref(), Some("https://auth.example"));
        assert_eq!(opened.user, data.user);
    }
}

#[test]
fn keeps_the_id_token_up_to_a_3800_character_cookie() {
    let store = store_at(ms(1_800_000_000_000));
    let mut kept: Option<String> = None;
    for length in 2400..3000 {
        let sealed = block_on(store.create(with_id_token(length))).unwrap();
        let opened = block_on(store.read(&sealed)).unwrap().unwrap();
        if opened.tokens.id_token.is_none() {
            let kept = kept.expect("dropped the ID token at the first length tried");
            assert!((3791..=3800).contains(&kept.len()), "{}", kept.len());
            return;
        }
        kept = Some(sealed);
    }
    panic!("never dropped the ID token");
}

#[test]
fn reads_the_id_token_of_a_cookie_sealed_with_one() {
    let vectors = vectors();
    let store = EncryptedCookieSessionStore::builder(vectors["secret"].as_str().unwrap())
        .key_context(vectors["key_context"].as_str().unwrap())
        .clock(Arc::new(At(ms(vectors["now_ms"].as_u64().unwrap()))))
        .build()
        .unwrap();
    let sealed = vectors["sealed"]["typescript"].as_str().unwrap();
    let opened = block_on(store.read(sealed)).unwrap().unwrap();
    assert_eq!(
        opened
            .tokens
            .id_token
            .map(|token| token.expose_secret().to_owned()),
        Some("id-token-1".to_owned())
    );
}

#[test]
fn reads_garbage_and_foreign_cookies_as_no_session() {
    let store = store_at(ms(1_800_000_000_000));
    let sealed = block_on(store.create(sample())).unwrap();
    let foreign = seal(
        &derive_seal_key(SECRET, "udibo:oauth2:bff:auth-request-cookie:v1"),
        &serde_json::to_vec(
            &json!({ "issuedAt": 1_800_000_000_000_u64, "data": session_to_json(&sample()) }),
        )
        .unwrap(),
    );
    let not_json = seal(
        &derive_seal_key(SECRET, SESSION_COOKIE_KEY_INFO),
        b"not json",
    );
    let wrong_shape = seal(
        &derive_seal_key(SECRET, SESSION_COOKIE_KEY_INFO),
        br#"{"issuedAt":1800000000000,"data":null}"#,
    );
    for garbage in [
        String::new(),
        sealed[..sealed.len() / 2].to_owned(),
        "%%%".to_owned(),
        foreign,
        not_json,
        wrong_shape,
    ] {
        assert_eq!(block_on(store.read(&garbage)).unwrap(), None, "{garbage}");
    }
}

#[test]
fn refuses_a_cookie_sealed_under_another_key_context() {
    let now = ms(1_800_000_000_000);
    let sealed = block_on(store_at(now).create(sample())).unwrap();
    let other = EncryptedCookieSessionStore::builder(SECRET)
        .key_context("https://other.example")
        .clock(Arc::new(At(now)))
        .build()
        .unwrap();
    assert_eq!(block_on(other.read(&sealed)).unwrap(), None);
}

#[test]
fn stops_reading_past_the_max_age() {
    let sealed_at = ms(1_800_000_000_000);
    let sealed = block_on(store_at(sealed_at).create(sample())).unwrap();
    let at_limit = store_at(sealed_at + DEFAULT_SESSION_MAX_AGE);
    assert!(block_on(at_limit.read(&sealed)).unwrap().is_some());
    let past = store_at(sealed_at + DEFAULT_SESSION_MAX_AGE + Duration::from_millis(1));
    assert_eq!(block_on(past.read(&sealed)).unwrap(), None);
    assert_eq!(past.max_age(), Some(DEFAULT_SESSION_MAX_AGE));
}

#[test]
fn reads_a_cookie_sealed_ahead_of_this_clock_as_fresh() {
    let sealed_at = ms(1_800_000_000_000);
    let sealed = block_on(store_at(sealed_at).create(sample())).unwrap();
    let behind = store_at(sealed_at - Duration::from_secs(60));
    assert!(block_on(behind.read(&sealed)).unwrap().is_some());
}

#[test]
fn opens_cookies_under_a_previous_secret_and_seals_under_the_first() {
    let now = ms(1_800_000_000_000);
    let old = block_on(store_at(now).create(sample())).unwrap();
    let rotated = EncryptedCookieSessionStore::builder("a-brand-new-32-byte-random-secret!!")
        .previous_secret(SECRET)
        .clock(Arc::new(At(now)))
        .build()
        .unwrap();
    assert_eq!(block_on(rotated.read(&old)).unwrap(), Some(sample()));
    let fresh = block_on(rotated.create(sample())).unwrap();
    assert_eq!(block_on(store_at(now).read(&fresh)).unwrap(), None);
}

#[test]
fn refuses_bad_configuration() {
    let build = |builder: EncryptedCookieSessionStoreBuilder| builder.build().unwrap_err();
    assert_eq!(
        build(EncryptedCookieSessionStore::builder("short")),
        CookieStoreConfigError::ShortSecret
    );
    assert_eq!(
        build(EncryptedCookieSessionStore::builder(SECRET).previous_secret("short")),
        CookieStoreConfigError::ShortSecret
    );
    assert_eq!(
        build(EncryptedCookieSessionStore::builder(SECRET).key_context("")),
        CookieStoreConfigError::EmptyKeyContext
    );
    assert_eq!(
        build(EncryptedCookieSessionStore::builder(SECRET).max_age(Duration::ZERO)),
        CookieStoreConfigError::ZeroMaxAge
    );
    let max_bytes = 1024 - SESSION_COOKIE_KEY_INFO.len() - ":context:".len();
    assert!(
        EncryptedCookieSessionStore::builder(SECRET)
            .key_context("x".repeat(max_bytes))
            .build()
            .is_ok()
    );
    assert_eq!(
        build(EncryptedCookieSessionStore::builder(SECRET).key_context("x".repeat(max_bytes + 1))),
        CookieStoreConfigError::LongKeyContext { max_bytes }
    );
    assert_eq!(
        cookie_keys(&[], SESSION_COOKIE_KEY_INFO, None).unwrap_err(),
        CookieStoreConfigError::NoSecret
    );
}

#[test]
fn debug_hides_the_keys() {
    let printed = format!("{:?}", store_at(UNIX_EPOCH));
    assert!(!printed.contains(SECRET));
    assert!(printed.contains("keys: 1"));
}
