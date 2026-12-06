//! The development identity provider's HTML: a sign-in page, a consent
//! screen, and the status page served at `/`.
//!
//! Hand-written markup with no client-side JavaScript, so the pages render
//! the same in a browser and in a test that only sends requests. Every
//! control a test needs carries a stable `id` and `name`.

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue, StatusCode};
use udibo_oauth2::Response;

use super::config::{DevIdpClient, DevIdpUser};

const STYLE: &str = "
  :root { color-scheme: light dark; }
  body {
    font: 16px/1.5 system-ui, sans-serif;
    margin: 0 auto; padding: 2rem 1.25rem; max-width: 40rem;
  }
  h1 { font-size: 1.5rem; margin: 0 0 0.25rem; }
  h2 { font-size: 1.05rem; margin: 1.75rem 0 0.5rem; }
  .banner {
    border: 1px solid currentColor; border-radius: 6px;
    padding: 0.5rem 0.75rem; margin-bottom: 1.5rem;
    font-size: 0.85rem; font-weight: 600; letter-spacing: 0.02em;
  }
  label { display: block; margin: 0.75rem 0 0.25rem; font-size: 0.9rem; }
  input {
    width: 100%; padding: 0.5rem; font: inherit;
    border: 1px solid currentColor; border-radius: 4px; background: transparent;
  }
  button {
    font: inherit; padding: 0.5rem 1rem; margin: 1rem 0.5rem 0 0;
    border: 1px solid currentColor; border-radius: 4px;
    background: transparent; cursor: pointer;
  }
  .error { font-weight: 600; margin-top: 1rem; }
  ul { padding-left: 1.25rem; }
  li { margin: 0.25rem 0; }
  code, .mono { font-family: ui-monospace, monospace; font-size: 0.9em; }
  .quick { display: flex; flex-wrap: wrap; gap: 0.5rem; }
  .quick button { margin: 0; }
  footer { margin-top: 2rem; font-size: 0.85rem; opacity: 0.75; }
";

pub(crate) fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

fn layout(title: &str, body: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{title}</title>
<style>{STYLE}</style>
</head>
<body>
<p class="banner" id="dev-only-banner">Development identity provider — never
expose this to a network you do not control.</p>
{body}
<footer>udibo-oauth2 <code>idp dev</code> · in-memory, no persistence</footer>
</body>
</html>
"#,
        title = escape_html(title),
    )
}

/// `html` as a response with the headers a browser and a test expect.
pub(crate) fn html_response(html: String, status: StatusCode) -> Response {
    let mut response = Response::new(Bytes::from(html));
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    add_page_security_headers(response.headers_mut());
    response
}

/// Headers every page carries: no scripts, no framing (so another local page
/// cannot clickjack the consent screen), no sniffing, no referrer.
///
/// There is deliberately no `form-action`: browsers apply it to the redirect
/// that follows the sign-in and consent posts, which would block the redirect
/// back to the client.
pub(crate) const PAGE_SECURITY_HEADERS: [(&str, &str); 4] = [
    (
        "content-security-policy",
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
    ),
    ("x-frame-options", "DENY"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
];

/// Sets [`PAGE_SECURITY_HEADERS`] on `headers`.
pub(crate) fn add_page_security_headers(headers: &mut HeaderMap) {
    for (name, value) in PAGE_SECURITY_HEADERS {
        headers.insert(name, HeaderValue::from_static(value));
    }
}

/// What [`login_page`] shows.
pub(crate) struct LoginPage<'a> {
    /// Where to continue after sign-in, usually the authorize URL.
    pub(crate) return_to: &'a str,
    /// Seeded users, offered as one-click buttons when `quick_sign_in` is on.
    pub(crate) users: &'a [DevIdpUser],
    /// Whether to offer the one-click buttons: off beyond loopback.
    pub(crate) quick_sign_in: bool,
    /// Single-use token the submission must carry.
    pub(crate) form_token: &'a str,
    /// Message above the form after a failed attempt.
    pub(crate) error: Option<&'a str>,
}

/// The sign-in page. Submits to `POST /login` with `username` and
/// `password`, or with `as=<username>` from a one-click button, and the
/// `form_token` it was rendered with.
pub(crate) fn login_page(page: &LoginPage<'_>) -> String {
    let LoginPage {
        return_to,
        users,
        quick_sign_in,
        form_token,
        error,
    } = *page;
    let quick_sign_in = if users.is_empty() || !quick_sign_in {
        String::new()
    } else {
        let buttons: Vec<String> = users
            .iter()
            .map(|user| {
                let username = escape_html(&user.username);
                format!(
                    r#"  <button type="submit" name="as" value="{username}" form="sign-in-form">Sign in as {username}</button>"#
                )
            })
            .collect();
        format!(
            r#"
<h2>Seeded users</h2>
<div class="quick">
{}
</div>"#,
            buttons.join("\n")
        )
    };
    let error = error.map_or_else(String::new, |error| {
        format!(
            r#"<p class="error" id="sign-in-error">{}</p>"#,
            escape_html(error)
        )
    });
    layout(
        "Sign in",
        &format!(
            r#"
<h1>Sign in</h1>
{error}
<form method="post" action="/login" id="sign-in-form">
  <input type="hidden" name="return_to" value="{return_to}">
  <input type="hidden" name="form_token" value="{form_token}">
  <label for="username">Username</label>
  <input id="username" name="username" autocomplete="username" autofocus>
  <label for="password">Password</label>
  <input id="password" name="password" type="password"
    autocomplete="current-password">
  <button type="submit" id="sign-in">Sign in</button>
</form>
{quick_sign_in}
"#,
            return_to = escape_html(return_to),
            form_token = escape_html(form_token),
        ),
    )
}

/// The consent screen shown when the config sets `"consent": "prompt"`.
/// Submits to `POST /consent` with `decision=approve` or `decision=deny`.
pub(crate) fn consent_page(
    client_id: &str,
    scope: Option<&str>,
    username: &str,
    return_to: &str,
    form_token: &str,
) -> String {
    layout(
        "Authorize application",
        &format!(
            r#"
<h1>Authorize application</h1>
<p><span class="mono">{client_id}</span> wants to access your
account as <span class="mono">{username}</span>.</p>
<h2>Requested scope</h2>
<p class="mono" id="requested-scope">{scope}</p>
<form method="post" action="/consent" id="consent-form">
  <input type="hidden" name="return_to" value="{return_to}">
  <input type="hidden" name="form_token" value="{form_token}">
  <button type="submit" name="decision" value="approve" id="approve">
    Approve
  </button>
  <button type="submit" name="decision" value="deny" id="deny">Deny</button>
</form>
"#,
            client_id = escape_html(client_id),
            username = escape_html(username),
            scope = scope
                .filter(|scope| !scope.is_empty())
                .map_or_else(|| "(no scope requested)".to_owned(), escape_html),
            return_to = escape_html(return_to),
            form_token = escape_html(form_token),
        ),
    )
}

/// The page served at `/`: what is seeded and where the endpoints are.
pub(crate) fn status_page(issuer: &str, users: &[DevIdpUser], clients: &[DevIdpClient]) -> String {
    let user_list: Vec<String> = users
        .iter()
        .map(|user| {
            format!(
                r#"  <li><span class="mono">{}</span> · sub
    <span class="mono">{}</span></li>"#,
                escape_html(&user.username),
                escape_html(&user.id),
            )
        })
        .collect();
    let client_list: Vec<String> = clients
        .iter()
        .map(|client| {
            let secret = if client.secret.is_some() {
                " · confidential client"
            } else {
                " · public client"
            };
            let redirect_uris: Vec<String> =
                client.redirect_uris.iter().map(|uri| escape_html(uri)).collect();
            let grants: Vec<String> = client.grants.iter().map(|grant| escape_html(grant)).collect();
            let redirect_uris = if redirect_uris.is_empty() {
                "(none)".to_owned()
            } else {
                redirect_uris.join(", ")
            };
            format!(
                r#"  <li><span class="mono">{}</span>{secret}<br>redirect URIs: <span class="mono">{redirect_uris}</span><br>grants: <span class="mono">{}</span></li>"#,
                escape_html(&client.id),
                grants.join(", "),
            )
        })
        .collect();
    let users = if user_list.is_empty() {
        "  <li>(none seeded)</li>".to_owned()
    } else {
        user_list.join("\n")
    };
    let clients = if client_list.is_empty() {
        "  <li>(none registered)</li>".to_owned()
    } else {
        client_list.join("\n")
    };
    layout(
        "Development identity provider",
        &format!(
            r#"
<h1>Development identity provider</h1>
<p>Issuer <span class="mono">{issuer}</span></p>
<h2>Endpoints</h2>
<ul>
  <li><a href="/.well-known/openid-configuration">
    /.well-known/openid-configuration</a></li>
  <li><a href="/jwks">/jwks</a></li>
  <li><span class="mono">/authorize</span>,
    <span class="mono">/token</span>,
    <span class="mono">/userinfo</span>,
    <span class="mono">/revoke</span>,
    <span class="mono">/introspect</span></li>
  <li><span class="mono">/login</span>,
    <span class="mono">/end_session</span>
    (also served at <span class="mono">/logout</span>)</li>
</ul>
<p>Passwords and client secrets are printed in the startup banner, not
here.</p>
<h2>Users</h2>
<ul>
{users}
</ul>
<h2>Clients</h2>
<ul>
{clients}
</ul>
<h2>Test control surface</h2>
<ul>
  <li><span class="mono">POST /__admin/reset</span> — drop every session,
    code, and token</li>
  <li><span class="mono">POST /__admin/session</span> — sign a user in
    without the form</li>
  <li><span class="mono">POST /__admin/tokens</span> — mint tokens without
    the browser</li>
  <li><span class="mono">GET /__admin/state</span> — what is seeded right
    now</li>
</ul>
"#,
            issuer = escape_html(issuer),
        ),
    )
}

/// A terminal page for a flow that ended without a redirect.
pub(crate) fn message_page(title: &str, message: &str) -> String {
    layout(
        title,
        &format!(
            r#"
<h1>{}</h1>
<p id="message">{}</p>
<p><a href="/">Back to the status page</a></p>
"#,
            escape_html(title),
            escape_html(message),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_every_html_special_character() {
        assert_eq!(
            escape_html(r#"<a href="x">'&'</a>"#),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;"
        );
    }

    #[test]
    fn escapes_the_return_url_and_error_on_the_sign_in_page() {
        let page = login_page(&LoginPage {
            return_to: "/authorize?a=1&b=\"2\"",
            users: &[],
            quick_sign_in: true,
            form_token: "t\"k",
            error: Some("<bad>"),
        });
        assert!(page.contains(r#"name="form_token" value="t&quot;k""#));
        assert!(page.contains(r#"value="/authorize?a=1&amp;b=&quot;2&quot;""#));
        assert!(page.contains(r#"<p class="error" id="sign-in-error">&lt;bad&gt;</p>"#));
    }

    #[test]
    fn says_when_no_scope_was_requested() {
        assert!(
            consent_page("app", None, "alice", "/authorize", "t").contains("(no scope requested)")
        );
        assert!(
            consent_page("app", Some(""), "alice", "/authorize", "t")
                .contains("(no scope requested)")
        );
    }
}
