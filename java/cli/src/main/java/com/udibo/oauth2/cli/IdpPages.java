package com.udibo.oauth2.cli;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpResponse;
import java.util.List;
import java.util.stream.Collectors;
import org.jspecify.annotations.Nullable;

/**
 * The development identity provider's HTML: a sign-in page, a consent screen, and the status page
 * served at {@code /}. Hand-written markup with no scripts, so the pages render the same in a
 * browser and in a test; every control a test needs carries a stable {@code id} and {@code name}.
 */
final class IdpPages {
  private static final String STYLE =
      """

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
      """;

  /**
   * Headers every page carries: no scripts, no framing, no sniffing, no referrer. There is no
   * {@code form-action}: browsers apply it to the redirect after the sign-in and consent posts.
   */
  static final List<String> SECURITY_HEADERS =
      List.of(
          "Content-Security-Policy",
          "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
          "X-Frame-Options",
          "DENY",
          "X-Content-Type-Options",
          "nosniff",
          "Referrer-Policy",
          "no-referrer");

  private IdpPages() {}

  static String escape(String value) {
    return value
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")
        .replace("'", "&#39;");
  }

  private static String layout(String title, String body) {
    return "<!DOCTYPE html>\n"
        + "<html lang=\"en\">\n"
        + "<head>\n"
        + "<meta charset=\"utf-8\">\n"
        + "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        + "<meta name=\"robots\" content=\"noindex\">\n"
        + "<title>"
        + escape(title)
        + "</title>\n"
        + "<style>"
        + STYLE
        + "</style>\n"
        + "</head>\n"
        + "<body>\n"
        + "<p class=\"banner\" id=\"dev-only-banner\">Development identity provider — never\n"
        + "expose this to a network you do not control.</p>\n"
        + body
        + "\n<footer>udibo-oauth2 <code>idp dev</code> · in-memory, no persistence</footer>\n"
        + "</body>\n"
        + "</html>\n";
  }

  /** An HTML response with the headers a browser and a test expect. */
  static HttpResponse html(String html, int status, HttpHeaders extra) {
    HttpHeaders.Builder headers = HttpHeaders.builder();
    for (HttpHeaders.Field field : extra.fields()) {
      headers.add(field.name(), field.value());
    }
    headers.set("Content-Type", "text/html; charset=utf-8");
    headers.set("Cache-Control", "no-store");
    for (int i = 0; i < SECURITY_HEADERS.size(); i += 2) {
      headers.set(SECURITY_HEADERS.get(i), SECURITY_HEADERS.get(i + 1));
    }
    return HttpResponse.of(status, headers.build(), html);
  }

  static HttpResponse html(String html, int status) {
    return html(html, status, HttpHeaders.EMPTY);
  }

  /**
   * The sign-in page. Submits to {@code POST /login} with {@code username} and {@code password}, or
   * with {@code as=<username>} from a one-click button, and the {@code form_token} it was rendered
   * with.
   */
  static String login(
      String returnTo,
      List<IdpConfig.DevUser> users,
      boolean quickSignIn,
      String formToken,
      @Nullable String error) {
    String quick =
        users.isEmpty() || !quickSignIn
            ? ""
            : "\n<h2>Seeded users</h2>\n<div class=\"quick\">\n"
                + users.stream()
                    .map(user ->
                        "  <button type=\"submit\" name=\"as\" value=\""
                            + escape(user.name())
                            + "\" form=\"sign-in-form\">Sign in as "
                            + escape(user.name())
                            + "</button>")
                    .collect(Collectors.joining("\n"))
                + "\n</div>\n";
    return layout(
        "Sign in",
        "\n<h1>Sign in</h1>\n"
            + (error == null
                ? ""
                : "<p class=\"error\" id=\"sign-in-error\">" + escape(error) + "</p>")
            + "\n<form method=\"post\" action=\"/login\" id=\"sign-in-form\">\n"
            + "  <input type=\"hidden\" name=\"return_to\" value=\""
            + escape(returnTo)
            + "\">\n"
            + "  <input type=\"hidden\" name=\"form_token\" value=\""
            + escape(formToken)
            + "\">\n"
            + "  <label for=\"username\">Username</label>\n"
            + "  <input id=\"username\" name=\"username\" autocomplete=\"username\" autofocus>\n"
            + "  <label for=\"password\">Password</label>\n"
            + "  <input id=\"password\" name=\"password\" type=\"password\"\n"
            + "    autocomplete=\"current-password\">\n"
            + "  <button type=\"submit\" id=\"sign-in\">Sign in</button>\n"
            + "</form>\n"
            + quick);
  }

  /**
   * The consent screen shown when the config sets {@code "consent": "prompt"}. Submits to {@code
   * POST /consent} with {@code decision=approve} or {@code decision=deny}.
   */
  static String consent(
      String clientId, @Nullable String scope, String username, String returnTo, String formToken) {
    return layout(
        "Authorize application",
        "\n<h1>Authorize application</h1>\n"
            + "<p><span class=\"mono\">"
            + escape(clientId)
            + "</span> wants to access your\naccount as <span class=\"mono\">"
            + escape(username)
            + "</span>.</p>\n"
            + "<h2>Requested scope</h2>\n"
            + "<p class=\"mono\" id=\"requested-scope\">"
            + (scope == null || scope.isEmpty() ? "(no scope requested)" : escape(scope))
            + "</p>\n"
            + "<form method=\"post\" action=\"/consent\" id=\"consent-form\">\n"
            + "  <input type=\"hidden\" name=\"return_to\" value=\""
            + escape(returnTo)
            + "\">\n"
            + "  <input type=\"hidden\" name=\"form_token\" value=\""
            + escape(formToken)
            + "\">\n"
            + "  <button type=\"submit\" name=\"decision\" value=\"approve\" id=\"approve\">\n"
            + "    Approve\n"
            + "  </button>\n"
            + "  <button type=\"submit\" name=\"decision\" value=\"deny\" id=\"deny\">Deny</button>\n"
            + "</form>\n");
  }

  /** The page served at {@code /}: what is seeded and where the endpoints are. */
  static String status(
      String issuer, List<IdpConfig.DevUser> users, List<IdpConfig.DevClient> clients) {
    String userList =
        users.stream()
            .map(user ->
                "  <li><span class=\"mono\">"
                    + escape(user.name())
                    + "</span> · sub\n    <span class=\"mono\">"
                    + escape(user.id())
                    + "</span></li>")
            .collect(Collectors.joining("\n"));
    String clientList =
        clients.stream()
            .map(client ->
                "  <li><span class=\"mono\">"
                    + escape(client.id())
                    + "</span>"
                    + (client.secret() != null ? " · confidential client" : " · public client")
                    + "<br>redirect URIs: <span class=\"mono\">"
                    + (client.redirectUris().isEmpty()
                        ? "(none)"
                        : client.redirectUris().stream()
                            .map(IdpPages::escape)
                            .collect(Collectors.joining(", ")))
                    + "</span><br>grants: <span class=\"mono\">"
                    + client.grantNames().stream()
                        .map(IdpPages::escape)
                        .collect(Collectors.joining(", "))
                    + "</span></li>")
            .collect(Collectors.joining("\n"));
    return layout(
        "Development identity provider",
        """

        <h1>Development identity provider</h1>
        <p>Issuer <span class="mono">%s</span></p>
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
        %s
        </ul>
        <h2>Clients</h2>
        <ul>
        %s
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
        """
            .formatted(
                escape(issuer),
                userList.isEmpty() ? "  <li>(none seeded)</li>" : userList,
                clientList.isEmpty() ? "  <li>(none registered)</li>" : clientList));
  }

  /** A terminal page for a flow that ended without a redirect. */
  static String message(String title, String message) {
    return layout(
        title,
        "\n<h1>"
            + escape(title)
            + "</h1>\n<p id=\"message\">"
            + escape(message)
            + "</p>\n<p><a href=\"/\">Back to the status page</a></p>\n");
  }
}
