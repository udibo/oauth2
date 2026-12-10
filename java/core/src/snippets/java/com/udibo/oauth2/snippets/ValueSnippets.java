package com.udibo.oauth2.snippets;

import com.udibo.oauth2.BasicAuth;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.Expiry;
import com.udibo.oauth2.Form;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.Pkce;
import com.udibo.oauth2.Presence;
import com.udibo.oauth2.PublicSuffixList;
import com.udibo.oauth2.RedirectUris;
import com.udibo.oauth2.ResourceIndicator;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.User;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/** Javadoc samples for the value types and helpers. */
final class ValueSnippets {
  private ValueSnippets() {}

  static String presence() {
    // @start region="presence"
    Presence<Long> maxAge = Presence.of(300L);
    String check =
        switch (maxAge) {
          case Presence.Absent<Long> absent -> "not recorded";
          case Presence.Null<Long> none -> "not requested";
          case Presence.Value<Long> value -> "at most " + value.value() + " seconds";
        };
    // @end
    return check;
  }

  static boolean grantType(String wireValue) {
    // @start region="grant-type"
    boolean exchange =
        switch (GrantType.parse(wireValue)) {
          case GrantType.Standard.TOKEN_EXCHANGE -> true;
          case GrantType.Standard standard -> false;
          case GrantType.Extension extension -> false;
        };
    // @end
    return exchange;
  }

  static String errorCode(String wireValue) {
    // @start region="error-code"
    String handling =
        switch (ErrorCode.of(wireValue)) {
          case ErrorCode.Standard.INVALID_GRANT -> "sign in again";
          case ErrorCode.Standard code -> "failed with " + code.status();
          case ErrorCode.Other other -> "unknown error " + other.value();
        };
    // @end
    return handling;
  }

  static void checkCode(boolean codeExpired) throws OAuth2Exception {
    if (codeExpired) {
      // @start region="oauth2-exception"
      throw OAuth2Exception.builder(ErrorCode.Standard.INVALID_GRANT)
          .description("The authorization code has expired.")
          .build();
      // @end
    }
  }

  static @Nullable String form() {
    // @start region="form"
    Form body = Form.parse("grant_type=client_credentials&scope=read");
    String grantType = body.first("grant_type"); // "client_credentials"
    // @end
    return grantType;
  }

  static Client client() {
    // @start region="client"
    record WebApp(String id, Set<GrantType> grants, List<String> redirectUris) implements Client {}

    Client client =
        new WebApp(
            "app",
            Set.of(GrantType.Standard.AUTHORIZATION_CODE, GrantType.Standard.REFRESH_TOKEN),
            List.of("https://app.example.com/callback"));
    // @end
    return client;
  }

  // @start region="user"
  record Member(String id, String email) implements User {}

  // @end

  static Scope scope() {
    // @start region="scope"
    Scope granted = Scope.parse("read write");
    boolean canRead = granted.contains("read"); // true
    Scope narrowed = granted.intersection(Scope.parse("read admin")); // "read"
    // @end
    return canRead ? narrowed : granted;
  }

  static boolean expiry(Token<App, Person> token, Clock clock) {
    // @start region="expiry"
    boolean expired =
        Expiry.isStoredExpired(token.accessTokenExpiresAt(), clock.instant(), Duration.ZERO);
    // @end
    return expired;
  }

  static String secret() {
    // @start region="secret"
    Secret token = Secret.of("2YotnFZFEjr1zCsicMWpAA");
    String printed = "token=" + token; // "token=[REDACTED]"
    String value = token.expose(); // "2YotnFZFEjr1zCsicMWpAA"
    // @end
    return printed + value;
  }

  static String resource() {
    // @start region="resource"
    String resource = ResourceIndicator.parse("https://api.example.com/inventory");
    // @end
    return resource;
  }

  static boolean pkce() throws Exception {
    // @start region="pkce"
    Secret verifier = Pkce.generateCodeVerifier();
    String challenge = Pkce.codeChallenge(verifier); // send with code_challenge_method=S256
    boolean ok = Pkce.verifyCodeChallenge(verifier, challenge, "S256"); // true
    // @end
    return ok;
  }

  static @Nullable String redirect(List<String> registered, String redirectUri) {
    // @start region="public-suffix"
    String entry = RedirectUris.match(registered, redirectUri, PublicSuffixList::isPublicSuffix);
    // @end
    return entry;
  }

  static String basicAuth() {
    // @start region="basic-auth"
    String header = BasicAuth.encode("my client", Secret.of("p+ss word"));
    BasicAuth credentials = BasicAuth.parse(header);
    String clientId = credentials.name(); // "my client"
    // @end
    return clientId;
  }
}
