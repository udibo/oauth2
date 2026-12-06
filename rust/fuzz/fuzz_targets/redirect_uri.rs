#![no_main]

use libfuzzer_sys::fuzz_target;
use udibo_oauth2::authorization::redirect_uri::{check_redirect_uri_pattern, match_redirect_uri};
use udibo_oauth2::url::{SafeReturnToOptions, safe_return_to};
use url::Url;

fuzz_target!(|candidate: &str| {
    let _ = check_redirect_uri_pattern(candidate, None);

    let registered = [
        "https://*.app.example.com/callback".to_owned(),
        "http://127.0.0.1/callback".to_owned(),
    ];
    if let Some(entry) = match_redirect_uri(&registered, candidate, None) {
        let url = Url::parse(candidate).expect("a matched redirect URI parses");
        let host = url.host_str().expect("a matched redirect URI has a host");
        if entry == registered[0] {
            assert_eq!(url.scheme(), "https");
            assert!(host.ends_with(".app.example.com"), "{candidate}");
            assert_eq!(url.path(), "/callback");
        } else {
            assert_eq!(url.scheme(), "http");
            assert_eq!(host, "127.0.0.1");
            assert_eq!(url.path(), "/callback");
        }
    }

    let options = SafeReturnToOptions::default();
    let target = safe_return_to(Some(candidate), "/", &options);
    assert!(target.starts_with('/'));
    assert!(
        !target.starts_with("//") && !target.starts_with("/\\"),
        "{target}"
    );
});
