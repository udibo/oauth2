//! The `auth-request-storage` suite against the BFF's encrypted-cookie
//! storage, driven as a browser would: each call is its own request carrying
//! the cookie the previous response set.
#![cfg(feature = "bff")]
#![allow(clippy::unwrap_used, reason = "test fixtures fail by panicking")]

use std::sync::{Arc, Mutex, PoisonError};

use http::HeaderMap;
use http::header::{COOKIE, HeaderValue};
use udibo_oauth2::bff::{AuthRequestStorageFactory, CookieJar, EncryptedCookieAuthRequestStorage};
use udibo_oauth2::client::{AuthRequestRecord, AuthRequestStorage};
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::services::async_trait;
use udibo_oauth2_testing::contract::{
    AuthRequestStorageFixture, Fixture, run_auth_request_storage_contract_tests,
};

struct Browser {
    storage: EncryptedCookieAuthRequestStorage,
    cookie: Mutex<Option<String>>,
}

impl Browser {
    fn request(&self) -> Arc<CookieJar> {
        let mut headers = HeaderMap::new();
        if let Some(cookie) = &*self.cookie.lock().unwrap_or_else(PoisonError::into_inner) {
            headers.insert(COOKIE, HeaderValue::from_str(cookie).unwrap());
        }
        Arc::new(CookieJar::from_headers(&headers))
    }

    fn respond(&self, jar: &CookieJar) {
        let name = self.storage.cookie_name();
        for header in jar.set_cookie_headers() {
            let pair = header
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned();
            let cleared = pair.strip_prefix(name).is_some_and(|rest| rest == "=");
            *self.cookie.lock().unwrap_or_else(PoisonError::into_inner) =
                (!cleared).then_some(pair);
        }
    }
}

#[async_trait]
impl AuthRequestStorage for Browser {
    async fn get(&self, state: &str) -> Result<Option<AuthRequestRecord>, ServiceError> {
        let jar = self.request();
        let found = self.storage.for_request(&jar).get(state).await;
        self.respond(&jar);
        found
    }

    async fn set(&self, state: &str, value: AuthRequestRecord) -> Result<(), ServiceError> {
        let jar = self.request();
        let done = self.storage.for_request(&jar).set(state, value).await;
        self.respond(&jar);
        done
    }

    async fn take(&self, state: &str) -> Result<Option<AuthRequestRecord>, ServiceError> {
        let jar = self.request();
        let taken = self.storage.for_request(&jar).take(state).await;
        self.respond(&jar);
        taken
    }

    async fn delete(&self, state: &str) -> Result<(), ServiceError> {
        let jar = self.request();
        let done = self.storage.for_request(&jar).delete(state).await;
        self.respond(&jar);
        done
    }

    async fn clear(&self) -> Result<(), ServiceError> {
        let jar = self.request();
        let done = self.storage.for_request(&jar).clear().await;
        self.respond(&jar);
        done
    }
}

#[async_trait]
impl Fixture for Browser {
    async fn new() -> Self {
        Self {
            storage: EncryptedCookieAuthRequestStorage::builder(
                b"a-32-byte-or-longer-random-secret!".to_vec(),
            )
            .key_context("https://app.example")
            .max_pending(1000)
            .build()
            .unwrap(),
            cookie: Mutex::new(None),
        }
    }
}

impl AuthRequestStorageFixture for Browser {
    fn auth_request_storage(&self) -> &dyn AuthRequestStorage {
        self
    }

    fn atomic_take(&self) -> bool {
        false
    }
}

run_auth_request_storage_contract_tests!(Browser);
