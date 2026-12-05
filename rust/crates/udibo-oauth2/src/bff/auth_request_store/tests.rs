use futures_executor::block_on;
use http::HeaderMap;
use http::header::{COOKIE, HeaderValue};
use serde_json::json;

use super::*;
use crate::bff::SESSION_COOKIE_KEY_INFO;
use crate::crypto::derive_seal_key;

const SECRET: &[u8] = b"test-secret-at-least-32-bytes-long!!";
const OTHER_SECRET: &[u8] = b"another-secret-at-least-32-bytes-long";
const NAME: &str = "oauth2_auth_request";
const NOW_MS: u64 = 1_800_000_000_000;

#[derive(Debug)]
struct At(SystemTime);

impl Clock for At {
    fn now(&self) -> SystemTime {
        self.0
    }
}

fn ms(value: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_millis(value)
}

fn insecure() -> CookieOptions {
    CookieOptions {
        secure: Some(false),
        ..CookieOptions::default()
    }
}

fn builder(secret: &[u8]) -> EncryptedCookieAuthRequestStorageBuilder {
    EncryptedCookieAuthRequestStorage::builder(secret.to_vec())
        .cookie(insecure())
        .clock(Arc::new(At(ms(NOW_MS))))
}

fn storage() -> EncryptedCookieAuthRequestStorage {
    builder(SECRET).build().unwrap()
}

fn record(created_at_ms: u64) -> AuthRequestRecord {
    let mut record = AuthRequestRecord::new("verifier", ms(created_at_ms));
    record.return_to = Some("/home".to_owned());
    record
}

fn jar(cookie: Option<&str>) -> Arc<CookieJar> {
    let mut headers = HeaderMap::new();
    if let Some(cookie) = cookie {
        headers.insert(COOKIE, HeaderValue::from_str(cookie).unwrap());
    }
    Arc::new(CookieJar::from_headers(&headers))
}

/// The `name=value` pair the last `Set-Cookie` for `name` leaves, or `None`
/// when it clears the cookie.
fn written(jar: &CookieJar, name: &str) -> Option<String> {
    let header = jar.set_cookie_headers().pop()?;
    let pair = header.to_str().unwrap().split(';').next()?.to_owned();
    let value = pair.strip_prefix(&format!("{name}="))?;
    (!value.is_empty()).then(|| pair.clone())
}

fn seal_all(
    storage: &EncryptedCookieAuthRequestStorage,
    entries: &[(&str, AuthRequestRecord)],
) -> Option<String> {
    let name = storage.cookie_name().to_owned();
    let mut cookie = None;
    for (state, value) in entries {
        let jar = jar(cookie.as_deref());
        block_on(storage.for_request(&jar).set(state, value.clone())).unwrap();
        cookie = written(&jar, &name).or(cookie);
    }
    cookie
}

fn read_back(
    storage: &EncryptedCookieAuthRequestStorage,
    cookie: Option<&str>,
    state: &str,
) -> Option<AuthRequestRecord> {
    block_on(storage.for_request(&jar(cookie)).get(state)).unwrap()
}

fn assert_same(found: Option<AuthRequestRecord>, expected: &AuthRequestRecord) {
    let found = found.expect("the record must read back");
    assert_eq!(record_to_json(&found), record_to_json(expected));
}

fn sealed_cookie(payload: &Value) -> String {
    let key = derive_seal_key(SECRET, AUTH_REQUEST_COOKIE_KEY_INFO);
    format!(
        "{NAME}={}",
        seal(&key, &serde_json::to_vec(payload).unwrap())
    )
}

#[test]
fn round_trips_a_record_through_the_cookie() {
    let storage = storage();
    let value = record(NOW_MS);
    let cookie = seal_all(&storage, &[("state-1", value.clone())]);
    assert_same(read_back(&storage, cookie.as_deref(), "state-1"), &value);
}

#[test]
fn takes_a_record_once_leaving_the_other_pending_sign_ins() {
    let storage = storage();
    let value = record(NOW_MS);
    let mut other = record(NOW_MS);
    other.return_to = Some("/other".to_owned());
    let cookie = seal_all(
        &storage,
        &[("state-1", value.clone()), ("state-2", other.clone())],
    );
    let jar = jar(cookie.as_deref());
    let taken = block_on(storage.for_request(&jar).take("state-1")).unwrap();
    assert_same(taken, &value);
    let remaining = written(&jar, NAME);
    assert!(read_back(&storage, remaining.as_deref(), "state-1").is_none());
    assert_same(read_back(&storage, remaining.as_deref(), "state-2"), &other);
    let again = self::jar(remaining.as_deref());
    assert!(
        block_on(storage.for_request(&again).take("state-1"))
            .unwrap()
            .is_none()
    );
}

#[test]
fn round_trips_the_max_age_and_scope_source_recorded_at_login_null_included() {
    let storage = storage();
    let mut pinned = record(NOW_MS);
    pinned.max_age = RecordedMaxAge::Seconds(300);
    pinned.scope_forwarded = Some(true);
    let mut unpinned = record(NOW_MS);
    unpinned.max_age = RecordedMaxAge::NotRequested;
    unpinned.scope_forwarded = Some(false);
    unpinned.scope = Some("openid profile".to_owned());
    unpinned.replaces_session = Some("session-1".into());
    let cookie = seal_all(
        &storage,
        &[("state-1", pinned.clone()), ("state-2", unpinned.clone())],
    );
    assert_same(read_back(&storage, cookie.as_deref(), "state-1"), &pinned);
    let found = read_back(&storage, cookie.as_deref(), "state-2").unwrap();
    assert_eq!(found.max_age, RecordedMaxAge::NotRequested);
    assert_same(Some(found), &unpinned);
}

#[test]
fn marks_the_cookie_http_only_and_same_site_lax_so_it_survives_the_idp_redirect() {
    let storage = storage();
    let jar = jar(None);
    block_on(storage.for_request(&jar).set("state-1", record(NOW_MS))).unwrap();
    let header = jar.set_cookie_headers().pop().unwrap();
    let header = header.to_str().unwrap();
    assert!(header.contains("; HttpOnly"), "{header}");
    assert!(header.contains("; SameSite=Lax"), "{header}");
    assert!(header.contains("; Max-Age=600"), "{header}");
}

#[test]
fn reads_nothing_from_a_cookie_sealed_with_a_different_secret() {
    let cookie = seal_all(&storage(), &[("state-1", record(NOW_MS))]);
    let other = builder(OTHER_SECRET).build().unwrap();
    assert!(read_back(&other, cookie.as_deref(), "state-1").is_none());
}

#[test]
fn opens_a_cookie_the_typescript_package_sealed_before_key_context_existed() {
    let cookie = "__Host-oauth2_auth_request=fY5oCRKT_zrn4R8qV-JBziRa63cQgxzV6_TnnhDkaXYRqIOMAQXTacYjKeph5EknAmYqXLfJ4kwklEXWFi8NHEY7SrLen4JxukXhXw5afNNJATebFOz-ymezkgs8CFPFi5a4Ml_2ee2ezNEjFKlfLw";
    let unbound = EncryptedCookieAuthRequestStorage::builder(
        b"fixture-secret-at-least-32-bytes-long!!".to_vec(),
    )
    .clock(Arc::new(At(ms(NOW_MS + 1_000))))
    .build()
    .unwrap();
    assert_same(
        read_back(&unbound, Some(cookie), "state-1"),
        &record(NOW_MS),
    );
}

#[test]
fn round_trips_under_a_key_context_and_keeps_contexts_apart() {
    let a = builder(SECRET).key_context("client-a").build().unwrap();
    let b = builder(SECRET).key_context("client-b").build().unwrap();
    let unbound = storage();
    let value = record(NOW_MS);
    let from_a = seal_all(&a, &[("state-1", value.clone())]);
    let from_b = seal_all(&b, &[("state-1", value.clone())]);
    let from_unbound = seal_all(&unbound, &[("state-1", value.clone())]);
    assert_same(read_back(&a, from_a.as_deref(), "state-1"), &value);
    assert!(read_back(&b, from_a.as_deref(), "state-1").is_none());
    assert!(read_back(&a, from_b.as_deref(), "state-1").is_none());
    assert!(read_back(&unbound, from_a.as_deref(), "state-1").is_none());
    assert!(read_back(&a, from_unbound.as_deref(), "state-1").is_none());
}

#[test]
fn refuses_at_build_a_key_context_too_long_for_the_key_derivation() {
    let longest = "a".repeat(1024 - format!("{AUTH_REQUEST_COOKIE_KEY_INFO}:context:").len());
    let bound = builder(SECRET)
        .key_context(longest.clone())
        .build()
        .unwrap();
    let value = record(NOW_MS);
    let cookie = seal_all(&bound, &[("state-1", value.clone())]);
    assert_same(read_back(&bound, cookie.as_deref(), "state-1"), &value);
    assert!(matches!(
        builder(SECRET).key_context(format!("{longest}a")).build(),
        Err(CookieStoreConfigError::LongKeyContext { .. })
    ));
}

#[test]
fn refuses_an_empty_key_context_and_a_short_secret() {
    assert_eq!(
        builder(SECRET).key_context("").build().unwrap_err(),
        CookieStoreConfigError::EmptyKeyContext
    );
    assert_eq!(
        builder(&[b'x'; 15]).build().unwrap_err(),
        CookieStoreConfigError::ShortSecret
    );
    assert!(builder(&[b'x'; 16]).build().is_ok());
}

#[test]
fn reads_no_pending_sign_in_from_an_authentic_cookie_of_another_shape() {
    let storage = storage();
    let valid = record_to_json(&record(NOW_MS));
    let mut string_time = valid.clone();
    string_time["createdAt"] = json!(NOW_MS.to_string());
    let payloads = [
        json!({ "state-1": null }),
        json!({ "state-1": "record" }),
        json!({ "state-1": { "codeVerifier": "verifier", "returnTo": "/home" } }),
        json!({ "state-1": string_time }),
        json!({ "state-1": { "codeVerifier": 7, "createdAt": NOW_MS } }),
        json!({ "state-1": { "codeVerifier": "v", "createdAt": NOW_MS, "maxAge": "300" } }),
        json!({ "state-1": { "codeVerifier": "v", "createdAt": NOW_MS, "maxAge": 1.5 } }),
        json!({ "state-1": { "codeVerifier": "v", "createdAt": NOW_MS, "scopeForwarded": "yes" } }),
        json!([valid]),
        json!("state-1"),
        json!(42),
        Value::Null,
    ];
    for payload in payloads {
        let cookie = sealed_cookie(&payload);
        assert!(
            read_back(&storage, Some(&cookie), "state-1").is_none(),
            "{payload}"
        );
    }
}

#[test]
fn reads_no_pending_sign_in_from_a_malformed_cookie() {
    let storage = storage();
    let long = "x".repeat(4000);
    for value in [
        "not-a-real-cookie",
        "%E0%A4%A",
        "!!!",
        "AAAAAAAAAAAAAAAAAA",
        long.as_str(),
    ] {
        let cookie = format!("{NAME}={value}");
        assert!(
            read_back(&storage, Some(&cookie), "state-1").is_none(),
            "{value}"
        );
    }
}

#[test]
fn reads_no_pending_sign_in_under_a_key_an_object_inherits() {
    let storage = storage();
    let cookie = seal_all(&storage, &[("state-1", record(NOW_MS))]);
    for state in ["constructor", "__proto__", "toString", "hasOwnProperty"] {
        assert!(read_back(&storage, None, state).is_none(), "{state}");
        assert!(
            read_back(&storage, cookie.as_deref(), state).is_none(),
            "{state}"
        );
    }
    assert_eq!(
        read_back(&storage, cookie.as_deref(), "state-1")
            .unwrap()
            .return_to
            .as_deref(),
        Some("/home")
    );
}

#[test]
fn drops_records_older_than_the_ttl() {
    let storage = storage();
    let cookie = seal_all(&storage, &[("state-1", record(NOW_MS - 11 * 60 * 1000))]);
    assert!(read_back(&storage, cookie.as_deref(), "state-1").is_none());
    let at_edge = seal_all(&storage, &[("state-1", record(NOW_MS - 10 * 60 * 1000))]);
    assert!(read_back(&storage, at_edge.as_deref(), "state-1").is_none());
    let inside = seal_all(
        &storage,
        &[("state-1", record(NOW_MS - 10 * 60 * 1000 + 1))],
    );
    assert!(read_back(&storage, inside.as_deref(), "state-1").is_some());
}

#[test]
fn keeps_concurrent_sign_ins_up_to_max_pending_evicting_the_oldest() {
    let storage = storage();
    let cookie = seal_all(
        &storage,
        &[
            ("oldest", record(NOW_MS - 3000)),
            ("older", record(NOW_MS - 2000)),
            ("newer", record(NOW_MS - 1000)),
            ("newest", record(NOW_MS)),
        ],
    );
    assert!(read_back(&storage, cookie.as_deref(), "oldest").is_none());
    assert_eq!(
        read_back(&storage, cookie.as_deref(), "older")
            .unwrap()
            .created_at,
        ms(NOW_MS - 2000)
    );
    assert_eq!(
        read_back(&storage, cookie.as_deref(), "newest")
            .unwrap()
            .created_at,
        ms(NOW_MS)
    );
}

fn long_record(created_at_ms: u64) -> AuthRequestRecord {
    let mut record = record(created_at_ms);
    record.return_to = Some(format!("/{}", "a".repeat(2047)));
    record
}

#[test]
fn drops_the_oldest_pending_records_rather_than_emit_a_cookie_past_the_browser_limit() {
    let storage = storage();
    let cookie = seal_all(
        &storage,
        &[
            ("oldest", long_record(NOW_MS - 2000)),
            ("older", long_record(NOW_MS - 1000)),
            ("newest", long_record(NOW_MS)),
        ],
    )
    .unwrap();
    assert!(cookie.len() <= 4096, "{}", cookie.len());
    assert!(read_back(&storage, Some(&cookie), "oldest").is_none());
    assert_eq!(
        read_back(&storage, Some(&cookie), "newest")
            .unwrap()
            .return_to,
        long_record(NOW_MS).return_to
    );
}

#[test]
fn never_drops_the_record_being_written_even_when_another_clock_stamped_one_later() {
    let storage = storage();
    let cookie = seal_all(
        &storage,
        &[
            ("skewed", long_record(NOW_MS + 60_000)),
            ("current", long_record(NOW_MS)),
        ],
    );
    assert!(read_back(&storage, cookie.as_deref(), "current").is_some());
    assert!(read_back(&storage, cookie.as_deref(), "skewed").is_none());

    let single = builder(SECRET).max_pending(1).build().unwrap();
    let cookie = seal_all(
        &single,
        &[
            ("skewed", record(NOW_MS + 60_000)),
            ("current", record(NOW_MS)),
        ],
    );
    assert_eq!(
        read_back(&single, cookie.as_deref(), "current")
            .unwrap()
            .created_at,
        ms(NOW_MS)
    );
}

#[test]
fn refuses_a_zero_max_pending_or_ttl() {
    assert_eq!(
        builder(SECRET).max_pending(0).build().unwrap_err(),
        CookieStoreConfigError::ZeroMaxPending
    );
    assert_eq!(
        builder(SECRET).ttl(Duration::ZERO).build().unwrap_err(),
        CookieStoreConfigError::ZeroTtl
    );
}

#[test]
fn forgets_a_record_after_delete_and_clears_every_record_at_once() {
    let storage = storage();
    let cookie = seal_all(&storage, &[("state-1", record(NOW_MS))]);
    let deleting = jar(cookie.as_deref());
    block_on(storage.for_request(&deleting).delete("state-1")).unwrap();
    assert_eq!(written(&deleting, NAME), None);
    assert!(
        deleting.set_cookie_headers()[0]
            .to_str()
            .unwrap()
            .starts_with("oauth2_auth_request=; Max-Age=0")
    );

    let cookie = seal_all(
        &storage,
        &[("state-1", record(NOW_MS)), ("state-2", record(NOW_MS))],
    );
    let clearing = jar(cookie.as_deref());
    block_on(storage.for_request(&clearing).clear()).unwrap();
    assert_eq!(written(&clearing, NAME), None);
    assert!(read_back(&storage, None, "state-2").is_none());
}

#[test]
fn names_the_cookie_by_its_prefix_rules() {
    let default = EncryptedCookieAuthRequestStorage::builder(SECRET.to_vec())
        .build()
        .unwrap();
    assert_eq!(default.cookie_name(), "__Host-oauth2_auth_request");
    let jar = jar(None);
    block_on(default.for_request(&jar).set("state-1", record(NOW_MS))).unwrap();
    let header = jar.set_cookie_headers().pop().unwrap();
    let header = header.to_str().unwrap();
    assert!(
        header.starts_with("__Host-oauth2_auth_request="),
        "{header}"
    );
    assert!(header.contains("; Path=/; HttpOnly; Secure"), "{header}");
    assert!(!header.contains("Domain"), "{header}");

    for cookie in [
        insecure(),
        CookieOptions {
            domain: Some("example.com".to_owned()),
            ..CookieOptions::default()
        },
        CookieOptions {
            path: Some("/auth".to_owned()),
            ..CookieOptions::default()
        },
    ] {
        let storage = EncryptedCookieAuthRequestStorage::builder(SECRET.to_vec())
            .cookie(cookie.clone())
            .build()
            .unwrap();
        assert_eq!(storage.cookie_name(), NAME, "{cookie:?}");
    }
}

#[test]
fn round_trips_under_the_prefixed_default_name() {
    let storage = EncryptedCookieAuthRequestStorage::builder(SECRET.to_vec())
        .clock(Arc::new(At(ms(NOW_MS))))
        .build()
        .unwrap();
    let value = record(NOW_MS);
    let cookie = seal_all(&storage, &[("state-1", value.clone())]);
    assert!(cookie.as_deref().unwrap().starts_with("__Host-"));
    assert_same(read_back(&storage, cookie.as_deref(), "state-1"), &value);
}

#[test]
fn refuses_an_explicit_name_its_attributes_contradict_naming_the_lost_request() {
    let error = EncryptedCookieAuthRequestStorage::builder(SECRET.to_vec())
        .cookie(CookieOptions {
            name: Some("__Host-pending".to_owned()),
            secure: Some(false),
            ..CookieOptions::default()
        })
        .build()
        .unwrap_err();
    assert!(
        matches!(&error, CookieStoreConfigError::Cookie(_)),
        "{error:?}"
    );
    assert!(
        error.to_string().contains("unknown state parameter"),
        "{error}"
    );
    let honored = EncryptedCookieAuthRequestStorage::builder(SECRET.to_vec())
        .cookie(CookieOptions {
            name: Some("pending".to_owned()),
            domain: Some("example.com".to_owned()),
            ..CookieOptions::default()
        })
        .build()
        .unwrap();
    assert_eq!(honored.cookie_name(), "pending");
}

#[test]
fn opens_neither_store_cookie_in_the_other_under_one_secret_and_key_context() {
    let auth_key = derive_seal_key(SECRET, AUTH_REQUEST_COOKIE_KEY_INFO);
    let session_key = derive_seal_key(SECRET, SESSION_COOKIE_KEY_INFO);
    let sealed = seal(&auth_key, b"{}");
    assert!(unseal(&session_key, &sealed).is_none());

    let session = crate::bff::EncryptedCookieSessionStore::builder(SECRET.to_vec())
        .key_context("app")
        .build()
        .unwrap();
    let storage = builder(SECRET).key_context("app").build().unwrap();
    let cookie = seal_all(&storage, &[("state-1", record(NOW_MS))]).unwrap();
    let value = cookie.split_once('=').unwrap().1;
    assert_eq!(
        block_on(crate::bff::SessionStore::read(&session, value)).unwrap(),
        None
    );
}

#[test]
fn memory_factory_shares_one_storage_across_requests() {
    let factory = MemoryAuthRequestStorageFactory::new();
    block_on(
        factory
            .for_request(&jar(None))
            .set("state-1", record(NOW_MS)),
    )
    .unwrap();
    assert!(
        block_on(factory.for_request(&jar(None)).take("state-1"))
            .unwrap()
            .is_some()
    );
    let shared: Arc<dyn AuthRequestStorage> = Arc::new(MemoryAuthRequestStorage::new());
    block_on(
        shared
            .for_request(&jar(None))
            .set("state-2", record(NOW_MS)),
    )
    .unwrap();
    assert!(block_on(shared.get("state-2")).unwrap().is_some());
}

#[test]
fn debug_hides_the_key() {
    let debug = format!("{:?}", storage());
    assert!(debug.contains("oauth2_auth_request"), "{debug}");
    assert!(!debug.contains("key"), "{debug}");
}

#[test]
fn opens_the_shared_auth_request_cookie_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../conformance/vectors/bff-auth-request-cookie.json"
    );
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let storage = EncryptedCookieAuthRequestStorage::builder(
        file["secret"].as_str().unwrap().as_bytes().to_vec(),
    )
    .key_context(file["key_context"].as_str().unwrap())
    .clock(Arc::new(At(ms(file["now_ms"].as_u64().unwrap()))))
    .build()
    .unwrap();
    let pending = file["pending"].as_object().unwrap();
    for (name, sealed) in file["sealed"].as_object().unwrap() {
        let cookie = format!("__Host-oauth2_auth_request={}", sealed.as_str().unwrap());
        for (state, expected) in pending {
            let found = read_back(&storage, Some(&cookie), state)
                .unwrap_or_else(|| panic!("{name} must open {state}"));
            assert_eq!(&record_to_json(&found), expected, "{name} {state}");
        }
    }
}
