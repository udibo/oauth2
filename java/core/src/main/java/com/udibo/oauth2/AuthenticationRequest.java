package com.udibo.oauth2;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The OpenID Connect authentication controls of an authorization request ({@code prompt}, {@code
 * max_age}, {@code acr_values}), as the authorization endpoint validated them, plus what the
 * request names that a sign-in or consent page shows.
 *
 * @param prompt the requested {@code prompt} values, each one the server supports; empty when
 *     absent
 * @param maxAge the requested {@code max_age} in seconds, or {@code null}
 * @param acrValues the requested {@code acr_values} in preference order; empty when absent
 * @param resource the syntactically valid {@code resource} (RFC 8707) the client asked for, exactly
 *     as spelled, when the code grant enables resource indicators and the request names one. It is
 *     not yet accepted by the resource policy, which runs after consent: do not record consent for
 *     it until a code is issued
 * @param actor the RFC 8693 actor the user authenticator returned, set only on the consent
 *     handler's call. A consent given here is the actor's, so never remember it as the user's
 */
public record AuthenticationRequest(
    List<String> prompt,
    @Nullable Long maxAge,
    List<String> acrValues,
    @Nullable String resource,
    @Nullable ActorClaim actor) {
  private static final long MAX_AUTH_TIME_SKEW_SECONDS = 60;
  private static final long MAX_SAFE_INTEGER = (1L << 53) - 1;

  /** Copies the lists. */
  public AuthenticationRequest {
    prompt = List.copyOf(prompt);
    acrValues = List.copyOf(acrValues);
  }

  /**
   * Reads {@code prompt}, {@code max_age} and {@code acr_values} from an authorization request's
   * parameters. A parameter sent without a value counts as omitted (OpenID Connect Core §3.1.2.1).
   *
   * @param params the request's parameters
   * @param promptValuesSupported the {@code prompt} values the server accepts
   * @return the request, with no resource or actor
   * @throws OAuth2Exception {@code invalid_request} for a repeated parameter, an unsupported {@code
   *     prompt} value, {@code none} combined with another value, or a {@code max_age} that is not a
   *     non-negative integer
   */
  static AuthenticationRequest parse(Form params, List<String> promptValuesSupported) {
    for (String name : List.of("prompt", "max_age", "acr_values")) {
      if (params.all(name).size() > 1) {
        throw invalidRequest(name + " parameter must not be repeated");
      }
    }
    List<String> prompt = spaceDelimited(params.first("prompt"));
    if (!promptValuesSupported.containsAll(prompt)) {
      throw invalidRequest("prompt value not supported");
    }
    if (prompt.contains("none") && prompt.size() > 1) {
      throw invalidRequest("prompt=none cannot be combined with other prompt values");
    }
    String rawMaxAge = params.first("max_age");
    Long maxAge = null;
    if (rawMaxAge != null && !rawMaxAge.isEmpty()) {
      if (!rawMaxAge.chars().allMatch(c -> c >= '0' && c <= '9')
          || rawMaxAge.length() > 16
          || Long.parseLong(rawMaxAge) > MAX_SAFE_INTEGER) {
        throw invalidRequest("max_age must be a non-negative integer");
      }
      maxAge = Long.parseLong(rawMaxAge);
    }
    return new AuthenticationRequest(
        prompt, maxAge, spaceDelimited(params.first("acr_values")), null, null);
  }

  private static List<String> spaceDelimited(@Nullable String value) {
    LinkedHashSet<String> out = new LinkedHashSet<>();
    if (value != null) {
      for (String piece : value.split(" ", -1)) {
        if (!piece.isEmpty()) {
          out.add(piece);
        }
      }
    }
    return new ArrayList<>(out);
  }

  private static OAuth2Exception invalidRequest(String description) {
    return OAuth2Exception.of(ErrorCode.Standard.INVALID_REQUEST, description);
  }

  /**
   * This request with a resource.
   *
   * @param value the resource, or {@code null}
   * @return the copy
   */
  public AuthenticationRequest withResource(@Nullable String value) {
    return new AuthenticationRequest(prompt, maxAge, acrValues, value, actor);
  }

  /**
   * This request with an actor.
   *
   * @param value the actor, or {@code null}
   * @return the copy
   */
  public AuthenticationRequest withActor(@Nullable ActorClaim value) {
    return new AuthenticationRequest(prompt, maxAge, acrValues, resource, value);
  }

  /**
   * Whether the request asked for a {@code prompt} value.
   *
   * @param value the prompt value
   * @return whether it was requested
   */
  public boolean prompts(String value) {
    return prompt.contains(value);
  }

  /**
   * Why an authentication does not meet this request's {@code prompt=login} and {@code max_age}
   * controls, as an {@code error_description}, or {@code null} when it does. This is the check the
   * authorization server applies before it issues a code.
   *
   * <p>{@code prompt=login} and {@code max_age=0} need {@code reauthenticated}. Any {@code max_age}
   * needs a recorded {@code authTime}, never more than a minute in the future; above zero it must
   * also be no older than {@code max_age} seconds. {@code acr_values} is a preference and never
   * fails the check.
   *
   * @param context the verified authentication event, or {@code null}
   * @param reauthenticated whether the user actively authenticated in response to this request
   * @param now the current time
   * @return the shortfall, or {@code null}
   */
  public @Nullable String shortfall(
      @Nullable AuthenticationContext context, boolean reauthenticated, Instant now) {
    Objects.requireNonNull(now, "now");
    if (prompt.contains("login") && !reauthenticated) {
      return "prompt=login requires the user to authenticate again";
    }
    Long max = maxAge;
    if (max == null) {
      return null;
    }
    if (max == 0 && !reauthenticated) {
      return "max_age=0 requires the user to authenticate again";
    }
    Instant authTime = context == null ? null : context.authTime();
    if (authTime == null) {
      return "max_age requires the time the user authenticated";
    }
    long age = now.getEpochSecond() - authTime.getEpochSecond();
    if (age < -MAX_AUTH_TIME_SKEW_SECONDS) {
      return "the user's authentication time is in the future";
    }
    if (max > 0 && age > max) {
      return "the user's last authentication is older than max_age";
    }
    return null;
  }

  /**
   * Whether an authentication meets this request's controls: {@link #shortfall} is {@code null}.
   * Call it from a user authenticator to decide whether to send the user to sign in again.
   *
   * @param context the verified authentication event, or {@code null}
   * @param reauthenticated whether the user actively authenticated in response to this request
   * @param now the current time
   * @return whether it is satisfied
   */
  public boolean satisfiedBy(
      @Nullable AuthenticationContext context, boolean reauthenticated, Instant now) {
    return shortfall(context, reauthenticated, now) == null;
  }
}
