package com.udibo.oauth2.bff;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.User;
import com.udibo.oauth2.http.HttpResponse;
import java.util.List;
import java.util.Objects;

/**
 * What {@link Bff#protect} decided for a request to a route the BFF itself serves.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public sealed interface Protected<TClient extends Client, TUser extends User> {
  /**
   * The request carries a valid token, from the session or its own {@code Authorization} header.
   * The response must carry {@code setCookies}.
   *
   * @param token the verified token
   * @param setCookies the {@code Set-Cookie} values to add to the response
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  record Authenticated<TClient extends Client, TUser extends User>(
      Token<TClient, TUser> token, List<String> setCookies) implements Protected<TClient, TUser> {
    /** Copies the cookie list. */
    public Authenticated {
      Objects.requireNonNull(token, "token");
      setCookies = List.copyOf(setCookies);
    }
  }

  /**
   * Answer with this response: the resource server's refusal, the CSRF guard's, or an unavailable
   * refresh.
   *
   * @param response the response, with its cookies
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  record Respond<TClient extends Client, TUser extends User>(HttpResponse response)
      implements Protected<TClient, TUser> {
    /** Checks the response is present. */
    public Respond {
      Objects.requireNonNull(response, "response");
    }
  }
}
