#![no_main]

use std::sync::LazyLock;

use futures_executor::block_on;
use http::{HeaderMap, HeaderValue, Method};
use libfuzzer_sys::fuzz_target;
use udibo_oauth2::dpop::{DpopOptions, DpopProofTarget, MemoryDpopReplayStore, verify_dpop_proof};
use udibo_oauth2_fuzz::FuzzApp;
use url::Url;

static URL: LazyLock<Url> =
    LazyLock::new(|| Url::parse("https://api.example.com/resource").expect("fixture URL parses"));

fuzz_target!(|proof: &[u8]| {
    let Ok(value) = HeaderValue::from_bytes(proof) else {
        return;
    };
    let mut headers = HeaderMap::new();
    headers.insert("dpop", value);
    let options = DpopOptions::<FuzzApp>::new(MemoryDpopReplayStore::new());
    let method = Method::GET;
    let target = DpopProofTarget::new(&method, &URL).with_access_token("token");
    let _ = block_on(verify_dpop_proof(&headers, &target, &options));
});
