use std::collections::HashSet;

use super::*;

fn assert_public_suffixes(domains: &[&str], expected: bool) {
    for domain in domains {
        assert_eq!(is_public_suffix(domain), expected, "{domain}");
    }
}

fn is_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    let alnum = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    !bytes.is_empty()
        && alnum(&bytes[0])
        && alnum(&bytes[bytes.len() - 1])
        && bytes.iter().all(|b| alnum(b) || *b == b'-')
}

fn has_rule_shape(rule: &str) -> bool {
    let rule = rule.strip_prefix('!').unwrap_or(rule);
    let rule = rule.strip_prefix("*.").unwrap_or(rule);
    rule.split('.').all(is_label)
}

#[test]
fn records_where_the_snapshot_came_from_and_when() {
    let info = public_suffix_list_info();
    assert_eq!(
        info.source,
        "https://publicsuffix.org/list/public_suffix_list.dat"
    );
    let date = info.retrieved.as_bytes();
    assert!(
        date.len() == 10
            && date.iter().enumerate().all(|(i, b)| if i == 4 || i == 7 {
                *b == b'-'
            } else {
                b.is_ascii_digit()
            })
    );
    assert!(
        info.sha256.len() == 64
            && info
                .sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    assert!(info.rule_count > 5000);
}

#[test]
fn counts_the_rules_it_actually_carries_so_a_partial_regeneration_fails() {
    assert_eq!(
        rules::RULES.split('\n').count(),
        public_suffix_list_info().rule_count
    );
}

#[test]
fn carries_every_rule_exactly_once() {
    let rules: Vec<_> = rules::RULES.split('\n').collect();
    assert_eq!(rules.iter().collect::<HashSet<_>>().len(), rules.len());
}

#[test]
fn carries_only_lowercase_punycode_rules_so_a_fetched_error_page_fails() {
    let bad: Vec<_> = rules::RULES
        .split('\n')
        .filter(|rule| !has_rule_shape(rule))
        .collect();
    assert_eq!(bad, Vec::<&str>::new());
}

#[test]
fn classifies_icann_registry_suffixes() {
    assert_public_suffixes(&["com", "net", "co.uk", "in-addr.arpa"], true);
    assert_public_suffixes(&["example.com", "example.co.uk", "www.example.com"], false);
}

#[test]
fn classifies_private_section_platform_suffixes() {
    assert_public_suffixes(
        &[
            "deno.net",
            "vercel.app",
            "pages.dev",
            "github.io",
            "s3.amazonaws.com",
            "s3.us-east-1.amazonaws.com",
            "blob.core.windows.net",
            "eu-west-1.elasticbeanstalk.com",
            "deed.page",
            "ferrite.run",
            "threadedstack.dev",
            "uk.app",
            "usercontent.me",
        ],
        true,
    );
}

#[test]
fn treats_one_tenants_slice_of_a_platform_as_registrable() {
    assert_public_suffixes(
        &[
            "myorg.deno.net",
            "myuser.github.io",
            "mybucket.s3.amazonaws.com",
        ],
        false,
    );
}

#[test]
fn applies_wildcard_rules() {
    assert_public_suffixes(
        &[
            "ck",
            "foo.ck",
            "x.r.appspot.com",
            "tenant.loop32.app",
            "team.strw.app",
        ],
        true,
    );
    assert_public_suffixes(
        &[
            "x.foo.ck",
            "r.appspot.com",
            "app.tenant.loop32.app",
            "strw.app",
        ],
        false,
    );
}

#[test]
fn applies_exception_rules_which_outrank_the_wildcard_they_sit_under() {
    assert_public_suffixes(&["www.ck", "anything.www.ck"], false);
}

#[test]
fn treats_an_unlisted_top_level_domain_as_a_public_suffix() {
    assert!(is_public_suffix("notarealtldanywhere"));
    assert!(!is_public_suffix("example.notarealtldanywhere"));
}

#[test]
fn normalizes_case_a_trailing_dot_and_unicode_to_punycode() {
    assert_public_suffixes(&["CO.UK", "co.uk.", "Deno.NET."], true);
    assert_public_suffixes(&["公司.cn", "xn--55qx5d.cn", "рф", "xn--p1ai"], true);
    assert_public_suffixes(&["example.рф", "example.公司.cn"], false);
}

#[test]
fn reports_an_unusable_host_as_a_public_suffix_so_callers_fail_closed() {
    assert_public_suffixes(&["", ".", "a..b", ".example.com"], true);
}
