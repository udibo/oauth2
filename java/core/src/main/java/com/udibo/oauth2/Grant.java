package com.udibo.oauth2;

import java.util.List;
import org.jspecify.annotations.Nullable;

/**
 * The grant contract the authorization server dispatches through. Implement it to add a grant type.
 * A grant holds no storage: the server passes the services to each call, so {@code S} names what
 * the grant needs. Build the token with {@link Grants#generateToken}.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 * @param <TServices> the services the grant reads
 */
public interface Grant<
    TClient extends Client, TUser extends User, TServices extends GrantServices<TClient, TUser>> {
  /**
   * The {@code grant_type} value this grant handles.
   *
   * @return the grant type
   */
  String grantType();

  /**
   * Whether this grant's tokens represent an end-user authentication, making them eligible for an
   * ID token. Grants with no authentication event, such as client credentials, answer {@code
   * false}.
   *
   * @return whether an ID token may be issued
   */
  boolean issuesIdToken();

  /**
   * The {@code issued_token_type} the token response states (RFC 8693 §2.2.1). {@code null} by
   * default, for grants whose responses carry none.
   *
   * @return the issued token type, or {@code null}
   */
  default @Nullable String issuedTokenType() {
    return null;
  }

  /**
   * Form parameters this grant reads once. The token endpoint refuses a request repeating one with
   * {@code invalid_request}, before authenticating the client. None by default.
   *
   * @return the parameter names
   */
  default List<String> singletonParameters() {
    return List.of();
  }

  /**
   * The services interface {@code S} names, checked against each request's services by the server
   * (rule 6 of the repository's {@code PORTING.md}): a raw type or a cast can hand the server
   * services the compiler never checked. A grant whose {@code S} extends {@link GrantServices}
   * returns that interface; the default is {@code GrantServices}.
   *
   * @return the services interface
   */
  default Class<?> servicesType() {
    return GrantServices.class;
  }

  /**
   * Authenticates the client presenting this grant's token request and says which check ran.
   *
   * @param request the token request
   * @param services the services
   * @return the client and the check that authenticated it
   * @throws Exception an {@link OAuth2Exception} to refuse, anything else on failure
   */
  AuthenticatedClient<TClient> authenticateClient(TokenRequest request, TServices services)
      throws Exception;

  /**
   * Exchanges the request for a token, saved.
   *
   * @param request the token request
   * @param services the services
   * @param client what {@link #authenticateClient} returned
   * @param binding the request's verified DPoP key, when it had one
   * @return the issued token
   * @throws Exception an {@link OAuth2Exception} to refuse, anything else on failure
   */
  IssuedToken<TClient, TUser> token(
      TokenRequest request,
      TServices services,
      AuthenticatedClient<TClient> client,
      TokenRequestBinding binding)
      throws Exception;
}
