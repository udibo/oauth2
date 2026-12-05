use super::*;

const CONSEQUENCE: &str = "the session would silently never persist";

fn options(secure: Option<bool>, path: Option<&str>, domain: Option<&str>) -> CookieOptions {
    CookieOptions {
        secure,
        path: path.map(str::to_owned),
        domain: domain.map(str::to_owned),
        ..CookieOptions::default()
    }
}

fn resolve(options: &CookieOptions) -> Result<String, CookieConfigError> {
    let attributes = CookieAttributes::resolve(options, SameSite::Lax);
    resolve_cookie_name(options, &attributes, "oauth2_session", CONSEQUENCE)
}

fn named(mut options: CookieOptions, name: &str) -> CookieOptions {
    options.name = Some(name.to_owned());
    options
}

fn jar(cookie: &str) -> CookieJar {
    let mut headers = HeaderMap::new();
    headers.insert(COOKIE, HeaderValue::from_str(cookie).unwrap());
    CookieJar::from_headers(&headers)
}

#[test]
fn prefixes_the_default_name_with_host_only_when_the_attributes_allow_it() {
    assert_eq!(
        resolve(&CookieOptions::default()).unwrap(),
        "__Host-oauth2_session"
    );
    for options in [
        options(Some(false), None, None),
        options(None, Some("/app"), None),
        options(None, None, Some("example.com")),
    ] {
        assert_eq!(resolve(&options).unwrap(), "oauth2_session", "{options:?}");
    }
}

#[test]
fn keeps_an_explicit_name_the_attributes_satisfy() {
    assert_eq!(
        resolve(&named(CookieOptions::default(), "__Host-sess")).unwrap(),
        "__Host-sess"
    );
    assert_eq!(
        resolve(&named(options(None, Some("/app"), None), "__Secure-sess")).unwrap(),
        "__Secure-sess"
    );
    assert_eq!(
        resolve(&named(options(Some(false), None, None), "sess")).unwrap(),
        "sess"
    );
}

#[test]
fn refuses_a_prefixed_name_the_attributes_contradict() {
    let error = resolve(&named(options(Some(false), None, None), "__Host-sess")).unwrap_err();
    assert!(
        error.to_string().contains("cookie secure is false"),
        "{error}"
    );
    let error = resolve(&named(
        options(None, None, Some("example.com")),
        "__host-sess",
    ))
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("cookie domain is \"example.com\""),
        "{error}"
    );
    let error = resolve(&named(options(None, Some("/app"), None), "__HOST-sess")).unwrap_err();
    assert!(
        error.to_string().contains("cookie path is \"/app\""),
        "{error}"
    );
    let error = resolve(&named(options(Some(false), None, None), "__Secure-sess")).unwrap_err();
    assert!(
        error.to_string().contains("\"__Secure-\" prefix"),
        "{error}"
    );
}

#[test]
fn refuses_same_site_none_without_secure_whatever_the_cookie_is_named() {
    for name in [None, Some("sess"), Some("__Host-sess")] {
        let mut insecure = options(Some(false), None, None);
        insecure.same_site = Some(SameSite::None);
        insecure.name = name.map(str::to_owned);
        let error = resolve(&insecure).unwrap_err();
        assert_eq!(
            error,
            CookieConfigError::SameSiteNoneInsecure {
                consequence: CONSEQUENCE
            },
            "{name:?}"
        );
        assert!(error.to_string().contains(CONSEQUENCE));
    }
}

#[test]
fn allows_same_site_none_on_a_secure_cookie_and_lax_or_strict_on_an_insecure_one() {
    let none = CookieOptions {
        same_site: Some(SameSite::None),
        ..CookieOptions::default()
    };
    assert_eq!(resolve(&none).unwrap(), "__Host-oauth2_session");
    for same_site in [SameSite::Lax, SameSite::Strict] {
        let mut insecure = options(Some(false), None, None);
        insecure.same_site = Some(same_site);
        assert_eq!(resolve(&insecure).unwrap(), "oauth2_session");
    }
}

#[test]
fn defaults_to_a_secure_host_bound_root_path_cookie() {
    assert_eq!(
        CookieAttributes::resolve(&CookieOptions::default(), SameSite::Lax),
        CookieAttributes {
            secure: true,
            path: "/".to_owned(),
            domain: None,
            same_site: SameSite::Lax,
            http_only: true,
        }
    );
}

#[test]
fn treats_an_empty_domain_as_host_bound() {
    let attributes = CookieAttributes::resolve(&options(None, None, Some("")), SameSite::Lax);
    assert_eq!(attributes.domain, None);
}

#[test]
fn refuses_names_and_attributes_a_set_cookie_header_cannot_carry() {
    for name in ["", "a b", "a;b", "a=b", "caf\u{e9}"] {
        assert!(
            matches!(
                resolve(&named(CookieOptions::default(), name)),
                Err(CookieConfigError::InvalidName { .. })
            ),
            "{name:?}"
        );
    }
    assert_eq!(
        resolve(&options(None, Some("/a;b"), None)).unwrap_err(),
        CookieConfigError::InvalidAttribute { attribute: "path" }
    );
    assert_eq!(
        resolve(&options(None, None, Some("a\r\nb"))).unwrap_err(),
        CookieConfigError::InvalidAttribute {
            attribute: "domain"
        }
    );
}

#[test]
fn reads_the_first_well_formed_cookie_of_a_name() {
    let jar = jar("other=1; sid=first; sid=second");
    assert_eq!(jar.get("sid").as_deref(), Some("first"));
    assert_eq!(jar.get("other").as_deref(), Some("1"));
    assert_eq!(jar.get("missing"), None);
    let skipped = self::jar("sid=bad\\value; sid=good");
    assert_eq!(skipped.get("sid").as_deref(), Some("good"));
}

#[test]
fn trims_spaces_and_tabs_and_drops_surrounding_quotes() {
    let jar = jar(" \tsid = \"quoted\" ;plain=\t value\t");
    assert_eq!(jar.get("sid").as_deref(), Some("quoted"));
    assert_eq!(jar.get("plain").as_deref(), Some("value"));
}

#[test]
fn decodes_escapes_and_keeps_runs_that_do_not_decode() {
    let jar = jar("a=caf%C3%A9; b=%E0%A4%A; c=ok%20then%FF; d=50%");
    assert_eq!(jar.get("a").as_deref(), Some("caf\u{e9}"));
    assert_eq!(jar.get("b").as_deref(), Some("%E0%A4%A"));
    assert_eq!(jar.get("c").as_deref(), Some("ok then%FF"));
    assert_eq!(jar.get("d").as_deref(), Some("50%"));
}

#[test]
fn joins_split_cookie_headers() {
    let mut headers = HeaderMap::new();
    headers.append(COOKIE, HeaderValue::from_static("a=1"));
    headers.append(COOKIE, HeaderValue::from_static("b=2"));
    let jar = CookieJar::from_headers(&headers);
    assert_eq!(jar.get("a").as_deref(), Some("1"));
    assert_eq!(jar.get("b").as_deref(), Some("2"));
}

#[test]
fn writes_set_cookie_headers_in_hono_attribute_order() {
    let jar = CookieJar::default();
    let attributes = CookieAttributes {
        secure: true,
        path: "/".to_owned(),
        domain: Some("example.com".to_owned()),
        same_site: SameSite::Lax,
        http_only: true,
    };
    jar.set(
        "name",
        "a b/c",
        &attributes,
        Some(Duration::from_millis(600_500)),
    );
    jar.delete("name", &attributes);
    jar.set(
        "long",
        "v",
        &attributes,
        Some(MAX_COOKIE_AGE + Duration::from_secs(1)),
    );
    let headers: Vec<_> = jar
        .set_cookie_headers()
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        headers,
        [
            "name=a%20b%2Fc; Max-Age=601; Domain=example.com; Path=/; HttpOnly; Secure; SameSite=Lax",
            "name=; Max-Age=0; Domain=example.com; Path=/; HttpOnly; Secure; SameSite=Lax",
            "long=v; Max-Age=34560000; Domain=example.com; Path=/; HttpOnly; Secure; SameSite=Lax",
        ]
    );
}

#[test]
fn reads_the_shared_cookie_header_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../conformance/vectors/bff-cookie-header.json"
    );
    let file: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for case in file["cases"].as_array().unwrap() {
        let jar = jar(case["cookie"].as_str().unwrap());
        assert_eq!(
            jar.get(case["cookie_name"].as_str().unwrap()).as_deref(),
            case["value"].as_str(),
            "{}",
            case["name"]
        );
    }
}
