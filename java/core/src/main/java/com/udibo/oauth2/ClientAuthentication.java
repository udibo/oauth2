package com.udibo.oauth2;

import com.udibo.oauth2.http.HttpRequest;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/**
 * Client authentication shared by the authorization server's endpoints and by the grants, so every
 * endpoint answers an unauthenticated or wrongly authenticated request the same way (RFC 6749
 * §2.3).
 */
public final class ClientAuthentication {
  private static final Pattern BASIC_SCHEME =
      Pattern.compile("(?:^|,)[ \\t]*basic(?:[ \\t]|$)", Pattern.CASE_INSENSITIVE);

  private ClientAuthentication() {}

  /**
   * Reads the credentials a request presents by the one client-authentication method it uses: HTTP
   * Basic (RFC 6749 §2.3.1), or {@code client_id}/{@code client_secret} in {@code body}, the form
   * body the endpoint already parsed. A {@code client_id} alone identifies a public client. An
   * {@code Authorization} header with a scheme other than Basic is not client authentication and is
   * ignored.
   *
   * @param request the request, for its {@code Authorization} header
   * @param body the request's form body
   * @return the presented credentials
   * @throws OAuth2Exception {@code invalid_request} when the request uses more than one method, or
   *     sends Basic credentials with a body {@code client_id} naming a different client; {@code
   *     invalid_client} when it presents no usable credentials or its Basic header is malformed
   */
  public static PresentedClientCredentials extract(HttpRequest request, Form body) {
    String authorization = request.headers().first("authorization").orElse(null);
    boolean usesBasic = authorization != null && BASIC_SCHEME.matcher(authorization).find();
    String clientId = body.first("client_id");
    String clientSecret = body.first("client_secret");
    int methods =
        (usesBasic ? 1 : 0)
            + (clientSecret != null ? 1 : 0)
            + (body.has("client_assertion") || body.has("client_assertion_type") ? 1 : 0);
    if (methods > 1) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.INVALID_REQUEST, "multiple client authentication methods");
    }
    if (usesBasic) {
      BasicAuth basic = BasicAuth.parse(authorization);
      if (clientId != null && !clientId.equals(basic.name())) {
        throw OAuth2Exception.of(
            ErrorCode.Standard.INVALID_REQUEST, "client_id does not match the Basic credentials");
      }
      return new PresentedClientCredentials(
          basic.name(),
          basic.pass(),
          basic.pass().isEmpty()
              ? ClientAuthenticationMethod.NONE
              : ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
    }
    if (clientId != null) {
      if (clientSecret != null) {
        return new PresentedClientCredentials(
            clientId,
            presentedSecret(clientSecret),
            clientSecret.isEmpty()
                ? ClientAuthenticationMethod.NONE
                : ClientAuthenticationMethod.CLIENT_SECRET_POST);
      }
      return new PresentedClientCredentials(clientId, null, ClientAuthenticationMethod.NONE);
    }
    if (authorization != null) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.INVALID_CLIENT, "unsupported authorization header");
    }
    throw OAuth2Exception.of(ErrorCode.Standard.INVALID_CLIENT, "client authentication required");
  }

  /**
   * Looks up the client the credentials authenticate. Pair it with {@link #extract} unless the
   * caller applies its own credential rules, as the authorization code grant does for PKCE.
   *
   * @param credentials the presented credentials
   * @param clientService the client service
   * @param <TClient> the application's client type
   * @return the client and the method that authenticated it
   * @throws OAuth2Exception {@code invalid_client} when no client matches or the service refuses
   *     with an OAuth2 error below 500, so the answer never reveals whether the client exists;
   *     {@code server_error} when the service fails any other way
   * @throws InterruptedException when the thread is interrupted
   */
  public static <TClient extends Client> AuthenticatedClient<TClient> authenticate(
      PresentedClientCredentials credentials, ClientService<TClient, ?> clientService)
      throws InterruptedException {
    Secret secret = credentials.clientSecret();
    FixedAnswer.Answer<TClient> found =
        FixedAnswer.run(() ->
            clientService.getAuthenticated(
                credentials.clientId(), secret == null ? null : secret.expose()));
    TClient client = found == null ? null : found.value();
    if (client == null) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_CLIENT, "client authentication failed");
    }
    return new AuthenticatedClient<>(client, credentials.method());
  }

  /**
   * Authenticates the client presenting {@code request}, from the credentials it presents by one
   * method. The server's endpoints and the grants share it, so a request that fails here fails
   * identically everywhere.
   *
   * @param request the request
   * @param body the request's form body
   * @param clientService the client service
   * @param <TClient> the application's client type
   * @return the client and the method that authenticated it
   * @throws OAuth2Exception as {@link #extract} and {@link #authenticate} do
   * @throws InterruptedException when the thread is interrupted
   */
  public static <TClient extends Client> AuthenticatedClient<TClient> authenticateRequest(
      HttpRequest request, Form body, ClientService<TClient, ?> clientService)
      throws InterruptedException {
    return authenticate(extract(request, body), clientService);
  }

  private static Secret presentedSecret(@Nullable String value) {
    if (value == null || Secret.isPlaceholder(value)) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_CLIENT, "client authentication failed");
    }
    return Secret.of(value);
  }
}
