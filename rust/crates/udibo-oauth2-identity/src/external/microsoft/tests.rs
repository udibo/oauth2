use super::*;
use crate::external::test_support::{FakeHttp, json};
use crate::external::{ExternalAuthFlow, ExternalAuthStart, OidcProvider, OidcProviderOptions};
use futures_executor::block_on;
use serde_json::json;

fn metadata() -> Value {
    json!({"issuer":TEMPLATE,"authorization_endpoint":"https://login.microsoftonline.com/a","token_endpoint":"https://login.microsoftonline.com/t","jwks_uri":"https://login.microsoftonline.com/k"})
}

fn connector(http: Arc<dyn HttpClient>, cache: Arc<dyn DiscoveryCache>) -> MicrosoftProvider {
    MicrosoftProvider::new(
        "common",
        "client",
        "secret",
        http,
        MicrosoftProviderOptions::new().with_discovery_cache(cache),
    )
    .unwrap()
}

#[test]
fn only_microsoft_can_reuse_the_template() {
    let http = FakeHttp::new(|_| json(200, &metadata()));
    let cache = Arc::new(MemoryDiscoveryCache::new());
    for _ in 0..2 {
        block_on(connector(http.clone(), cache.clone()).discover()).unwrap();
    }
    assert_eq!(http.sent().len(), 1);
    for shared in [cache, Arc::new(MemoryDiscoveryCache::new())] {
        let before = http.sent().len();
        let generic = OidcProvider::new(
            issuer("common"),
            "client",
            http.clone(),
            OidcProviderOptions::new().with_discovery_cache(shared),
        )
        .unwrap();
        let result = block_on(
            ExternalAuthFlow::new(Arc::new(generic))
                .start("https://app.test/callback", ExternalAuthStart::default()),
        );
        assert_eq!(result.unwrap_err().code(), Code::Configuration);
        assert!(
            http.sent().len() > before,
            "ordinary discovery must miss the Microsoft cache entry"
        );
    }
}

#[test]
fn revalidate_a_cached_document_before_using_it() {
    let cache = Arc::new(MemoryDiscoveryCache::new());
    let mut bad = metadata();
    bad["issuer"] = json!("https://evil.example");
    block_on(cache.resolve(
        &format!("{}#microsoft", issuer("common")),
        Box::pin(async { Ok(serde_json::from_value(bad).unwrap()) }),
    ))
    .unwrap();
    let http = FakeHttp::new(|_| json(200, &metadata()));
    let error = block_on(connector(http.clone(), cache).discover()).unwrap_err();
    assert_eq!(error.code(), Code::Configuration);
    assert!(http.sent().is_empty());
}

#[test]
fn discovery_requires_an_object_even_when_an_array_matches_the_struct() {
    let http = FakeHttp::new(|_| {
        let mut fields = vec![
            json!(TEMPLATE),
            json!("https://example.com/a"),
            json!("https://example.com/t"),
        ];
        fields.resize(17, Value::Null);
        fields.push(json!("https://example.com/k"));
        json(200, &Value::Array(fields))
    });
    let error =
        block_on(connector(http, Arc::new(MemoryDiscoveryCache::new())).discover()).unwrap_err();
    assert_eq!(error.code(), Code::Configuration);
}
