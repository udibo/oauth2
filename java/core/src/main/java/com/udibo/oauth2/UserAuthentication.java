package com.udibo.oauth2;

import com.udibo.oauth2.http.HttpResponse;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * What a {@link UserAuthenticator} answers: the user signed in, the user refused, or a response to
 * send instead, such as a redirect to a sign-in page.
 *
 * @param <TUser> the application's user type
 */
public sealed interface UserAuthentication<TUser extends User> {
  /**
   * The user is signed in, and the authorization continues.
   *
   * @param user the user
   * @param authorizedScope the scope the user already authorized for this client, or {@code null}
   *     for none on record. Consent is needed unless it covers the whole accepted scope; an empty
   *     scope is a real grant that lets a scope-less request skip consent
   * @param authenticationContext the verified authentication event, or {@code null}; report the
   *     {@code acr} the sign-in achieved, never the requested one
   * @param reauthenticated whether the user actively authenticated in response to this request,
   *     which {@code prompt=login} and {@code max_age=0} need
   * @param actor the RFC 8693 actor when someone else acts as the user; the code records it and no
   *     refresh token is issued
   * @param <TUser> the application's user type
   */
  record SignedIn<TUser extends User>(
      TUser user,
      @Nullable Scope authorizedScope,
      @Nullable AuthenticationContext authenticationContext,
      boolean reauthenticated,
      @Nullable ActorClaim actor)
      implements UserAuthentication<TUser> {
    /** Checks the user. */
    public SignedIn {
      Objects.requireNonNull(user, "user");
    }

    /**
     * A signed-in user with nothing authorized, no recorded event, and no actor.
     *
     * @param user the user
     * @param <TUser> the application's user type
     * @return the outcome
     */
    public static <TUser extends User> SignedIn<TUser> of(TUser user) {
      return new SignedIn<>(user, null, null, false, null);
    }

    /**
     * This outcome with an authorized scope.
     *
     * @param value the scope, or {@code null}
     * @return the copy
     */
    public SignedIn<TUser> withAuthorizedScope(@Nullable Scope value) {
      return new SignedIn<>(user, value, authenticationContext, reauthenticated, actor);
    }

    /**
     * This outcome with an authentication event.
     *
     * @param value the event, or {@code null}
     * @param fresh whether the user authenticated in response to this request
     * @return the copy
     */
    public SignedIn<TUser> withAuthentication(
        @Nullable AuthenticationContext value, boolean fresh) {
      return new SignedIn<>(user, authorizedScope, value, fresh, actor);
    }

    /**
     * This outcome with an actor.
     *
     * @param value the actor, or {@code null}
     * @return the copy
     */
    public SignedIn<TUser> withActor(@Nullable ActorClaim value) {
      return new SignedIn<>(user, authorizedScope, authenticationContext, reauthenticated, value);
    }
  }

  /**
   * The user refused: the server redirects with {@code access_denied}. Use it for "the user said
   * no", not for "the user is not signed in yet".
   *
   * @param <TUser> the application's user type
   */
  record Denied<TUser extends User>() implements UserAuthentication<TUser> {}

  /**
   * A response sent to the browser as it is, ending the authorization for now. Under {@code
   * prompt=none} the server answers {@code login_required} instead.
   *
   * @param response the response
   * @param <TUser> the application's user type
   */
  record Reply<TUser extends User>(HttpResponse response) implements UserAuthentication<TUser> {
    /** Checks the response. */
    public Reply {
      Objects.requireNonNull(response, "response");
    }
  }
}
