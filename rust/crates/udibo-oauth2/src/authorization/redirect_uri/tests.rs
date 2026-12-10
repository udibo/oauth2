use super::*;
use crate::public_suffix::is_public_suffix;

const PATTERN: &str = "https://myapp-*.myorg.deno.net/auth/callback";

fn psl() -> Option<&'static IsPublicSuffix> {
    Some(&is_public_suffix)
}

fn check(pattern: &str) -> Option<RedirectUriPatternViolation> {
    check_redirect_uri_pattern(pattern, psl())
}

fn rule(pattern: &str) -> Option<RedirectUriPatternRule> {
    check(pattern).map(|violation| violation.rule)
}

fn owned(registered: &[&str]) -> Vec<String> {
    registered.iter().map(|entry| (*entry).to_owned()).collect()
}

fn matched(registered: &[&str], redirect_uri: &str) -> Option<String> {
    match_redirect_uri(&owned(registered), redirect_uri, psl()).map(str::to_owned)
}

fn matched_without_list(registered: &[&str], redirect_uri: &str) -> Option<String> {
    match_redirect_uri(&owned(registered), redirect_uri, None).map(str::to_owned)
}

fn some(value: &str) -> Option<String> {
    Some(value.to_owned())
}

use RedirectUriPatternRule as Rule;

#[test]
fn is_true_when_the_redirect_uri_contains_a_wildcard() {
    assert!(is_redirect_uri_pattern(PATTERN));
}

#[test]
fn is_false_for_a_literal_redirect_uri() {
    assert!(!is_redirect_uri_pattern(
        "https://myapp.myorg.deno.net/auth/callback"
    ));
}

#[test]
fn accepts_a_wildcard_on_the_leftmost_label_of_an_owned_subdomain() {
    assert_eq!(check(PATTERN), None);
}

#[test]
fn accepts_a_bare_wildcard_label() {
    assert_eq!(check("https://*.preview.example.com/cb"), None);
}

#[test]
fn accepts_a_wildcard_between_a_prefix_and_a_suffix() {
    assert_eq!(check("https://pr-*-web.myorg.deno.net/cb"), None);
}

#[test]
fn has_nothing_to_check_on_a_literal_redirect_uri() {
    assert_eq!(check("http://localhost:8001/auth/callback"), None);
}

#[test]
fn refuses_a_pattern_that_is_not_a_parseable_absolute_url() {
    assert_eq!(rule("myapp-*.myorg.deno.net/cb"), Some(Rule::Syntax));
}

#[test]
fn refuses_a_pattern_that_is_not_https() {
    assert_eq!(rule("http://myapp-*.myorg.deno.net/cb"), Some(Rule::Scheme));
}

#[test]
fn refuses_more_than_one_wildcard() {
    assert_eq!(
        rule("https://*-*.myorg.deno.net/cb"),
        Some(Rule::WildcardCount)
    );
    assert_eq!(
        rule("https://*.myorg.deno.net/*"),
        Some(Rule::WildcardCount)
    );
}

#[test]
fn refuses_a_wildcard_outside_the_host() {
    for pattern in [
        "https://myapp.myorg.deno.net/*",
        "https://myapp.myorg.deno.net/cb?next=*",
        "https://myapp.myorg.deno.net/cb#*",
        "https://*@myapp.myorg.deno.net/cb",
    ] {
        assert_eq!(rule(pattern), Some(Rule::WildcardPlacement), "{pattern}");
    }
}

#[test]
fn refuses_a_wildcard_on_a_label_that_is_not_the_leftmost() {
    assert_eq!(
        rule("https://myapp.*.deno.net/cb"),
        Some(Rule::WildcardPlacement)
    );
}

#[test]
fn refuses_a_wildcard_whose_parent_domain_is_a_public_suffix() {
    for pattern in [
        "https://*.deno.net/cb",
        "https://myapp-*.deno.net/cb",
        "https://*.vercel.app/cb",
        "https://*.pages.dev/cb",
        "https://*.co.uk/cb",
        "https://*.s3.amazonaws.com/cb",
        "https://*.s3.us-east-1.amazonaws.com/cb",
        "https://*.blob.core.windows.net/cb",
        "https://*.eu-west-1.elasticbeanstalk.com/cb",
        "https://*.blogspot.com/cb",
        "https://*.github.io/cb",
    ] {
        assert_eq!(rule(pattern), Some(Rule::ParentDomain), "{pattern}");
    }
}

#[test]
fn refuses_a_parent_domain_whose_own_children_are_public_suffixes() {
    for pattern in [
        "https://*.r.appspot.com/cb",
        "https://*.compute.amazonaws.com/cb",
        "https://*.compute-1.amazonaws.com/cb",
    ] {
        assert_eq!(rule(pattern), Some(Rule::ParentDomain), "{pattern}");
    }
}

#[test]
fn refuses_a_public_suffix_the_old_platform_denylist_never_named() {
    for pattern in [
        "https://*.user.srcf.net/cb",
        "https://*.abiko.chiba.jp/cb",
        "https://*.centralus.azurestaticapps.net/cb",
        "https://*.cdn.cloudflare.net/cb",
    ] {
        assert_eq!(rule(pattern), Some(Rule::ParentDomain), "{pattern}");
    }
}

#[test]
fn accepts_a_wildcard_directly_on_a_registrable_apex() {
    assert_eq!(check("https://*.example.com/cb"), None);
    assert_eq!(check("https://*.example.co.uk/cb"), None);
}

#[test]
fn accepts_a_wildcard_on_one_tenants_slice_of_a_platform() {
    for pattern in [
        PATTERN,
        "https://*.myorg.deno.net/cb",
        "https://*.myuser.github.io/cb",
        "https://*.mybucket.s3.amazonaws.com/cb",
        "https://*.www.ck/cb",
    ] {
        assert_eq!(check(pattern), None, "{pattern}");
    }
}

#[test]
fn normalizes_an_internationalized_parent_domain_before_checking_it() {
    assert_eq!(rule("https://*.xn--p1ai/cb"), Some(Rule::ParentDomain));
    assert_eq!(check("https://*.example.xn--p1ai/cb"), None);
}

#[test]
fn treats_a_trailing_dot_as_the_same_host_rather_than_an_extra_label() {
    assert_eq!(rule("https://*.deno.net./cb"), Some(Rule::ParentDomain));
    assert_eq!(check("https://myapp-*.myorg.deno.net./cb"), None);
}

#[test]
fn refuses_an_empty_host_label() {
    for pattern in [
        "https://*..example.com/cb",
        "https://*.a..example.com/cb",
        "https://*.deno.net../cb",
    ] {
        assert_eq!(rule(pattern), Some(Rule::Syntax), "{pattern}");
    }
}

#[test]
fn refuses_every_pattern_when_no_public_suffix_list_is_supplied() {
    for pattern in [
        PATTERN,
        "https://*.preview.example.com/cb",
        "https://*.deno.net/cb",
    ] {
        assert_eq!(
            check_redirect_uri_pattern(pattern, None).map(|v| v.rule),
            Some(Rule::ParentDomain),
            "{pattern}"
        );
    }
}

#[test]
fn still_checks_the_syntax_rules_without_a_public_suffix_list() {
    let rule = |pattern| check_redirect_uri_pattern(pattern, None).map(|v| v.rule);
    assert_eq!(rule("http://*.a.b.com/cb"), Some(Rule::Scheme));
    assert_eq!(rule("https://a.b.com/*"), Some(Rule::WildcardPlacement));
    assert_eq!(rule("https://literal.example.com/cb"), None);
}

#[test]
fn uses_the_supplied_list_rather_than_a_built_in_one() {
    let internal_only = |domain: &str| domain == "internal.test";
    assert_eq!(
        check_redirect_uri_pattern("https://*.internal.test/cb", Some(&internal_only))
            .map(|v| v.rule),
        Some(Rule::ParentDomain)
    );
    assert_eq!(
        check_redirect_uri_pattern("https://*.deno.net/cb", Some(&internal_only)),
        None
    );
}

#[test]
fn names_the_violated_rule_and_the_reason_in_the_message() {
    let message = |pattern| check(pattern).map(|v| v.message);
    assert_eq!(
        message("http://*.a.example.com/cb").as_deref(),
        Some(
            "\"http://*.a.example.com/cb\" must use https. A wildcard registration covers hosts \
             that do not exist yet, so the authorization code it receives has to be protected \
             in transit."
        )
    );
    assert_eq!(
        message("https://*.deno.net/cb").as_deref(),
        Some(
            "\"https://*.deno.net/cb\" wildcards \"deno.net\", which is a public suffix — anyone \
             can register a name directly under it, obtain a neighbouring host, and receive your \
             authorization codes. Put the wildcard under a domain your organization registered, \
             for example https://myapp-*.myorg.deno.net/callback."
        )
    );
    assert_eq!(
        message("https://*.r.appspot.com/cb").as_deref(),
        Some(
            "\"https://*.r.appspot.com/cb\" wildcards \"r.appspot.com\", whose subdomains are \
             each a public suffix belonging to a different registrant, so a neighbouring host is \
             available to anyone. Put the wildcard under a domain your organization registered."
        )
    );
    assert_eq!(
        check_redirect_uri_pattern("https://*.preview.example.com/cb", None)
            .map(|v| v.message)
            .as_deref(),
        Some(
            "\"https://*.preview.example.com/cb\" cannot be registered: this server has no \
             Public Suffix List, so it cannot tell whether \"preview.example.com\" is a \
             namespace your organization controls or one anyone can obtain a host under. \
             Register the callback URLs in full, or ask the operator to configure \
             isPublicSuffix."
        )
    );
}

#[test]
fn returns_the_registered_entry_a_request_matches_exactly() {
    assert_eq!(
        matched(
            &["https://www.example.com/cb"],
            "https://www.example.com/cb"
        ),
        some("https://www.example.com/cb")
    );
}

#[test]
fn returns_none_when_nothing_matches() {
    assert_eq!(
        matched(&["https://www.example.com/cb"], "https://evil.com/cb"),
        None
    );
}

#[test]
fn still_matches_a_plaintext_loopback_registration_exactly() {
    let registered = "http://localhost:8001/auth/callback";
    assert_eq!(matched(&[registered], registered), some(registered));
}

#[test]
fn does_not_tolerate_a_differing_path_query_or_port() {
    for requested in [
        "https://www.example.com/cb2",
        "https://www.example.com/cb?x=1",
        "https://www.example.com:8443/cb",
        "https://www.example.com/cb#f",
    ] {
        assert_eq!(
            matched(&["https://www.example.com/cb"], requested),
            None,
            "{requested}"
        );
    }
}

#[test]
fn prefers_an_exact_match_over_a_pattern() {
    let exact = "https://myapp-a1b2.myorg.deno.net/auth/callback";
    assert_eq!(matched(&[PATTERN, exact], exact), some(exact));
}

#[test]
fn needs_no_public_suffix_list_for_a_literal_registration() {
    assert_eq!(
        matched_without_list(
            &["https://www.example.com/cb"],
            "https://www.example.com/cb"
        ),
        some("https://www.example.com/cb")
    );
}

#[test]
fn matches_an_os_assigned_port_against_a_portless_loopback_registration() {
    assert_eq!(
        matched(
            &["http://127.0.0.1/callback"],
            "http://127.0.0.1:53211/callback"
        ),
        some("http://127.0.0.1/callback")
    );
}

#[test]
fn matches_an_os_assigned_port_against_a_registration_that_named_a_different_port() {
    assert_eq!(
        matched(
            &["http://127.0.0.1:8080/callback"],
            "http://127.0.0.1:53211/callback"
        ),
        some("http://127.0.0.1:8080/callback")
    );
}

#[test]
fn matches_the_bracketed_ipv6_loopback_literal_on_any_port() {
    for requested in ["http://[::1]:53211/callback", "http://[::1]/callback"] {
        assert_eq!(
            matched(&["http://[::1]/callback"], requested),
            some("http://[::1]/callback"),
            "{requested}"
        );
    }
    assert_eq!(
        matched(
            &["http://[::1]/callback"],
            "http://[0:0:0:0:0:0:0:1]:9999/callback"
        ),
        None,
        "another spelling of the address"
    );
}

#[test]
fn relaxes_the_port_for_an_https_loopback_registration_too() {
    assert_eq!(
        matched(
            &["https://127.0.0.1/callback"],
            "https://127.0.0.1:7777/callback"
        ),
        some("https://127.0.0.1/callback")
    );
}

#[test]
fn relaxes_only_the_port_on_loopback() {
    for requested in [
        "http://127.0.0.1:53211/callback2",
        "http://127.0.0.1:53211/",
        "http://127.0.0.1:53211/callback?code=x",
        "http://127.0.0.1:53211/callback#f",
        "https://127.0.0.1:53211/callback",
        "http://[::1]:53211/callback",
        "http://127.0.0.2:53211/callback",
        "http://user@127.0.0.1:53211/callback",
    ] {
        assert_eq!(
            matched(&["http://127.0.0.1/callback"], requested),
            None,
            "{requested}"
        );
    }
}

#[test]
fn never_relaxes_the_port_for_localhost_which_is_a_name_and_not_a_literal() {
    assert_eq!(
        matched(
            &["http://localhost/callback"],
            "http://localhost:53211/callback"
        ),
        None
    );
    assert_eq!(
        matched(
            &["http://localhost:8001/callback"],
            "http://localhost:9002/callback"
        ),
        None
    );
}

#[test]
fn never_relaxes_the_port_for_a_non_loopback_host() {
    for (registration, requested) in [
        (
            "https://www.example.com/cb",
            "https://www.example.com:8443/cb",
        ),
        (
            "https://www.example.com:8443/cb",
            "https://www.example.com/cb",
        ),
        ("http://10.0.0.1/cb", "http://10.0.0.1:8080/cb"),
        (
            "http://127.0.0.1.evil.com/cb",
            "http://127.0.0.1.evil.com:8080/cb",
        ),
    ] {
        assert_eq!(matched(&[registration], requested), None, "{requested}");
    }
}

#[test]
fn needs_no_public_suffix_list_to_relax_a_loopback_port() {
    assert_eq!(
        matched_without_list(
            &["http://127.0.0.1/callback"],
            "http://127.0.0.1:53211/callback"
        ),
        some("http://127.0.0.1/callback")
    );
}

#[test]
fn prefers_an_exact_registration_over_a_port_relaxed_loopback_one() {
    assert_eq!(
        matched(
            &[
                "http://127.0.0.1:8080/callback",
                "http://127.0.0.1:53211/callback"
            ],
            "http://127.0.0.1:53211/callback"
        ),
        some("http://127.0.0.1:53211/callback")
    );
}

#[test]
fn matches_a_per_deploy_hostname() {
    assert_eq!(
        matched(
            &[PATTERN],
            "https://myapp-a1b2c3.myorg.deno.net/auth/callback"
        ),
        some(PATTERN)
    );
}

#[test]
fn matches_a_bare_wildcard_label() {
    let pattern = "https://*.preview.example.com/cb";
    assert_eq!(
        matched(&[pattern], "https://pr-42.preview.example.com/cb"),
        some(pattern)
    );
}

#[test]
fn matches_a_wildcard_on_a_registrable_apex() {
    let pattern = "https://*.example.com/cb";
    assert_eq!(
        matched(&[pattern], "https://pr-42.example.com/cb"),
        some(pattern)
    );
}

#[test]
fn requires_the_wildcard_labels_prefix_and_suffix() {
    let pattern = "https://pr-*-web.myorg.deno.net/cb";
    assert_eq!(
        matched(&[pattern], "https://pr-42-web.myorg.deno.net/cb"),
        some(pattern)
    );
    assert_eq!(
        matched(&[pattern], "https://other-42-web.myorg.deno.net/cb"),
        None
    );
    assert_eq!(
        matched(&[pattern], "https://pr-42-api.myorg.deno.net/cb"),
        None
    );
}

#[test]
fn requires_the_wildcard_to_stand_for_at_least_one_character() {
    let pattern = "https://pr-*-web.myorg.deno.net/cb";
    assert_eq!(
        matched(&[pattern], "https://pr-x-web.myorg.deno.net/cb"),
        some(pattern)
    );
    for requested in [
        "https://pr--web.myorg.deno.net/cb",
        "https://pr-web.myorg.deno.net/cb",
    ] {
        assert_eq!(matched(&[pattern], requested), None, "{requested}");
    }
    assert_eq!(
        matched(&[PATTERN], "https://myapp-.myorg.deno.net/auth/callback"),
        None
    );
}

#[test]
fn refuses_a_wildcard_spanning_a_dot() {
    for requested in [
        "https://myapp-x.evil.myorg.deno.net/auth/callback",
        "https://myapp-x.evil.deno.net/auth/callback",
        "https://evil.myapp-x.myorg.deno.net/auth/callback",
    ] {
        assert_eq!(matched(&[PATTERN], requested), None, "{requested}");
    }
}

#[test]
fn refuses_a_scheme_downgrade() {
    assert_eq!(
        matched(&[PATTERN], "http://myapp-a1b2.myorg.deno.net/auth/callback"),
        None
    );
}

#[test]
fn never_matches_an_invalid_pattern() {
    for (pattern, requested) in [
        (
            "https://myapp.myorg.deno.net/*",
            "https://myapp.myorg.deno.net/anything",
        ),
        ("https://*.deno.net/cb", "https://attacker.deno.net/cb"),
        (
            "https://*.r.appspot.com/cb",
            "https://attacker.r.appspot.com/cb",
        ),
        (
            "https://*-*.myorg.deno.net/cb",
            "https://a-b.myorg.deno.net/cb",
        ),
        ("http://*.a.example.com/cb", "http://x.a.example.com/cb"),
    ] {
        assert_eq!(matched(&[pattern], requested), None, "{pattern}");
    }
}

#[test]
fn never_matches_a_pattern_when_no_public_suffix_list_is_supplied() {
    assert_eq!(
        matched_without_list(
            &[PATTERN],
            "https://myapp-a1b2.myorg.deno.net/auth/callback"
        ),
        None
    );
}

#[test]
fn refuses_a_requested_redirect_uri_that_is_itself_a_pattern() {
    assert_eq!(matched(&[PATTERN], PATTERN), None);
    let pattern = "https://*.preview.example.com/cb";
    assert_eq!(matched(&[pattern], pattern), None);
}

#[test]
fn refuses_a_request_whose_port_path_or_query_differs_from_the_pattern() {
    for requested in [
        "https://myapp-a1.myorg.deno.net:8443/auth/callback",
        "https://myapp-a1.myorg.deno.net/auth/callback2",
        "https://myapp-a1.myorg.deno.net/auth/callback?next=https://evil.com",
        "https://myapp-a1.myorg.deno.net/auth/callback#x",
    ] {
        assert_eq!(matched(&[PATTERN], requested), None, "{requested}");
    }
}

#[test]
fn refuses_a_host_with_a_different_number_of_labels() {
    assert_eq!(
        matched(&[PATTERN], "https://myapp-a1.deno.net/auth/callback"),
        None
    );
}

#[test]
fn refuses_a_trailing_dot_host_that_would_inflate_the_label_count() {
    assert_eq!(
        matched(&["https://*.deno.net./cb"], "https://attacker.deno.net./cb"),
        None
    );
    assert_eq!(
        matched(
            &["https://*.s3.amazonaws.com/cb"],
            "https://attacker-bucket.s3.amazonaws.com/cb"
        ),
        None
    );
}

#[test]
fn refuses_a_trailing_dot_spelling_of_a_host_the_pattern_covers() {
    assert_eq!(
        matched(
            &[PATTERN],
            "https://myapp-a1b2.myorg.deno.net./auth/callback"
        ),
        None
    );
}

#[test]
fn refuses_an_empty_leftmost_label_that_would_satisfy_any_affix() {
    assert_eq!(
        matched(&["https://*.a.example.com/cb"], "https://.a.example.com/cb"),
        None
    );
    assert_eq!(
        matched(
            &["https://*.a.b.example.com/cb"],
            "https://x..b.example.com/cb"
        ),
        None
    );
}

#[test]
fn refuses_a_percent_encoded_wildcard_in_the_requested_host() {
    assert_eq!(
        matched(
            &["https://a*b.x.example.com/cb"],
            "https://a%2Ab.x.example.com/cb"
        ),
        None
    );
}

#[test]
fn refuses_userinfo_the_pattern_did_not_register() {
    assert_eq!(
        matched(
            &[PATTERN],
            "https://evil@myapp-a1.myorg.deno.net/auth/callback"
        ),
        None
    );
}
