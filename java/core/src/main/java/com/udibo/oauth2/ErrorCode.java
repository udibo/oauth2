package com.udibo.oauth2;

import com.udibo.httperror.ProblemDefaults;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * An OAuth error code: one of the {@link Standard} codes in {@code spec/errors.yaml}, or an {@link
 * Other} code read from the wire (rule 11 of the repository's {@code PORTING.md}).
 *
 * <p>{@link #of(String)} always parses a known code to its {@link Standard} constant, so a
 * comparison cannot be bypassed by spelling; codes compare exactly and case-sensitively. The
 * library only ever emits {@link Standard} codes.
 *
 * {@snippet :
 * String handling =
 *     switch (ErrorCode.of(wireValue)) {
 *       case ErrorCode.Standard.INVALID_GRANT -> "sign in again";
 *       case ErrorCode.Standard code -> "failed with " + code.status();
 *       case ErrorCode.Other other -> "unknown error " + other.value();
 *     };
 * }
 */
public sealed interface ErrorCode permits ErrorCode.Standard, ErrorCode.Other {
  /**
   * The code as it appears on the wire, such as {@code invalid_grant}.
   *
   * @return the code
   */
  String value();

  /**
   * Parses a code: a known value gives its {@link Standard} constant, anything else an {@link
   * Other}.
   *
   * @param value the code as read from the wire
   * @return the code
   */
  static ErrorCode of(String value) {
    Standard standard = Standard.BY_VALUE.get(value);
    return standard != null ? standard : new Other(value);
  }

  /** The codes {@code spec/errors.yaml} lists, with their status and response rules. */
  enum Standard implements ErrorCode {
    /**
     * {@code invalid_request}, <a
     * href="https://datatracker.ietf.org/doc/html/rfc6749#section-5.2">rfc6749#section-5.2</a>.
     */
    INVALID_REQUEST("invalid_request", 400, "Invalid Request", true, true),
    /**
     * {@code invalid_client}, <a
     * href="https://datatracker.ietf.org/doc/html/rfc6749#section-5.2">rfc6749#section-5.2</a>.
     */
    INVALID_CLIENT("invalid_client", 401, "Invalid Client", false, false),
    /**
     * {@code invalid_grant}, <a
     * href="https://datatracker.ietf.org/doc/html/rfc6749#section-5.2">rfc6749#section-5.2</a>.
     */
    INVALID_GRANT("invalid_grant", 400, "Invalid Grant", false, false),
    /**
     * {@code unauthorized_client}, <a
     * href="https://datatracker.ietf.org/doc/html/rfc6749#section-5.2">rfc6749#section-5.2</a>.
     */
    UNAUTHORIZED_CLIENT("unauthorized_client", 400, "Unauthorized Client", false, false),
    /**
     * {@code unsupported_grant_type}, <a
     * href="https://datatracker.ietf.org/doc/html/rfc6749#section-5.2">rfc6749#section-5.2</a>.
     */
    UNSUPPORTED_GRANT_TYPE("unsupported_grant_type", 400, "Unsupported Grant Type", false, false),
    /**
     * {@code invalid_scope}, <a
     * href="https://datatracker.ietf.org/doc/html/rfc6749#section-5.2">rfc6749#section-5.2</a>.
     */
    INVALID_SCOPE("invalid_scope", 400, "Invalid Scope", false, false),
    /**
     * {@code access_denied}, <a
     * href="https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1">rfc6749#section-4.1.2.1</a>.
     */
    ACCESS_DENIED("access_denied", 401, "Access Denied", false, false),
    /**
     * {@code unsupported_response_type}, <a
     * href="https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1">rfc6749#section-4.1.2.1</a>.
     */
    UNSUPPORTED_RESPONSE_TYPE(
        "unsupported_response_type", 400, "Unsupported Response Type", false, false),
    /**
     * {@code server_error}, <a
     * href="https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1">rfc6749#section-4.1.2.1</a>.
     */
    SERVER_ERROR("server_error", 500, "Server Error", false, false),
    /**
     * {@code temporarily_unavailable}, <a
     * href="https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1">rfc6749#section-4.1.2.1</a>.
     */
    TEMPORARILY_UNAVAILABLE(
        "temporarily_unavailable", 503, "Temporarily Unavailable", false, false, "retry-after"),
    /**
     * {@code unsupported_token_type}, <a
     * href="https://datatracker.ietf.org/doc/html/rfc7009#section-2.2.1">rfc7009#section-2.2.1</a>.
     */
    UNSUPPORTED_TOKEN_TYPE("unsupported_token_type", 400, "Unsupported Token Type", false, false),
    /**
     * {@code invalid_token}, <a
     * href="https://datatracker.ietf.org/doc/html/rfc6750#section-3.1">rfc6750#section-3.1</a>.
     */
    INVALID_TOKEN("invalid_token", 401, "Invalid Token", true, true),
    /**
     * {@code insufficient_scope}, <a
     * href="https://datatracker.ietf.org/doc/html/rfc6750#section-3.1">rfc6750#section-3.1</a>.
     */
    INSUFFICIENT_SCOPE("insufficient_scope", 403, "Insufficient Scope", true, true),
    /** {@code insufficient_permissions}. */
    INSUFFICIENT_PERMISSIONS(
        "insufficient_permissions", 403, "Insufficient Permissions", false, false),
    /**
     * {@code invalid_target}, <a
     * href="https://datatracker.ietf.org/doc/html/rfc8707#section-2">rfc8707#section-2</a>.
     */
    INVALID_TARGET("invalid_target", 400, "Invalid Target", false, false),
    /**
     * {@code invalid_dpop_proof}, <a
     * href="https://datatracker.ietf.org/doc/html/rfc9449#section-5">rfc9449#section-5</a>.
     */
    INVALID_DPOP_PROOF("invalid_dpop_proof", 400, "Invalid DPoP Proof", false, true),
    /**
     * {@code use_dpop_nonce}, <a
     * href="https://datatracker.ietf.org/doc/html/rfc9449#section-8">rfc9449#section-8</a>.
     */
    USE_DPOP_NONCE("use_dpop_nonce", 400, "Use DPoP Nonce", false, true, "dpop-nonce"),
    /**
     * {@code authorization_pending}, <a
     * href="https://datatracker.ietf.org/doc/html/rfc8628#section-3.5">rfc8628#section-3.5</a>.
     */
    AUTHORIZATION_PENDING("authorization_pending", 400, "Authorization Pending", false, false),
    /**
     * {@code slow_down}, <a
     * href="https://datatracker.ietf.org/doc/html/rfc8628#section-3.5">rfc8628#section-3.5</a>.
     */
    SLOW_DOWN("slow_down", 400, "Slow Down", false, false),
    /**
     * {@code expired_token}, <a
     * href="https://datatracker.ietf.org/doc/html/rfc8628#section-3.5">rfc8628#section-3.5</a>.
     */
    EXPIRED_TOKEN("expired_token", 400, "Expired Token", false, false),
    /**
     * {@code login_required}, <a
     * href="https://openid.net/specs/openid-connect-core-1_0.html#AuthError">openid-connect-core-1_0.html#AuthError</a>.
     */
    LOGIN_REQUIRED("login_required", 400, "Login Required", false, false),
    /**
     * {@code consent_required}, <a
     * href="https://openid.net/specs/openid-connect-core-1_0.html#AuthError">openid-connect-core-1_0.html#AuthError</a>.
     */
    CONSENT_REQUIRED("consent_required", 400, "Consent Required", false, false),
    /**
     * {@code interaction_required}, <a
     * href="https://openid.net/specs/openid-connect-core-1_0.html#AuthError">openid-connect-core-1_0.html#AuthError</a>.
     */
    INTERACTION_REQUIRED("interaction_required", 400, "Interaction Required", false, false),
    /**
     * {@code account_selection_required}, <a
     * href="https://openid.net/specs/openid-connect-core-1_0.html#AuthError">openid-connect-core-1_0.html#AuthError</a>.
     */
    ACCOUNT_SELECTION_REQUIRED(
        "account_selection_required", 400, "Account Selection Required", false, false),
    /**
     * {@code request_not_supported}, <a
     * href="https://openid.net/specs/openid-connect-core-1_0.html#AuthError">openid-connect-core-1_0.html#AuthError</a>.
     */
    REQUEST_NOT_SUPPORTED("request_not_supported", 400, "Request Not Supported", false, false),
    /**
     * {@code request_uri_not_supported}, <a
     * href="https://openid.net/specs/openid-connect-core-1_0.html#AuthError">openid-connect-core-1_0.html#AuthError</a>.
     */
    REQUEST_URI_NOT_SUPPORTED(
        "request_uri_not_supported", 400, "Request URI Not Supported", false, false),
    /** {@code not_found}. */
    NOT_FOUND("not_found", 404, "Not Found", false, false);

    private static final Set<String> RESPONSE_HEADERS =
        Set.of("content-type", "cache-control", "pragma", "www-authenticate");
    static final Map<String, Standard> BY_VALUE =
        Stream.of(values())
            .collect(Collectors.toUnmodifiableMap(Standard::value, Function.identity()));

    private final String value;
    private final int status;
    private final String title;
    private final boolean bearerChallenge;
    private final boolean dpopChallenge;

    @SuppressWarnings("ImmutableEnumChecker") // Set.of is unmodifiable.
    private final Set<String> headers;

    Standard(
        String value,
        int status,
        String title,
        boolean bearerChallenge,
        boolean dpopChallenge,
        String... headers) {
      this.value = value;
      this.status = status;
      this.title = title;
      this.bearerChallenge = bearerChallenge;
      this.dpopChallenge = dpopChallenge;
      this.headers = Set.of(headers);
    }

    @Override
    public String value() {
      return value;
    }

    /**
     * The HTTP status an error of this code is answered with.
     *
     * @return the status
     */
    public int status() {
      return status;
    }

    /**
     * The Problem Details title.
     *
     * @return the title
     */
    public String title() {
      return title;
    }

    /**
     * The {@code error_description} an error of this code gets when it has no exposed message of
     * its own, which comes from its status.
     *
     * @return the default description
     */
    public String defaultDescription() {
      return ProblemDefaults.detail(status);
    }

    /**
     * Whether a resource server names this code in its Bearer {@code WWW-Authenticate} challenge.
     *
     * @return true when the Bearer challenge carries the code
     */
    public boolean bearerChallenge() {
      return bearerChallenge;
    }

    /**
     * Whether a resource server names this code in its DPoP {@code WWW-Authenticate} challenge.
     *
     * @return true when the DPoP challenge carries the code
     */
    public boolean dpopChallenge() {
      return dpopChallenge;
    }

    /**
     * The headers an error of this code may carry by itself, in lower case, beyond those every
     * error response may carry: {@code retry-after} for {@code temporarily_unavailable} and {@code
     * dpop-nonce} for {@code use_dpop_nonce}.
     *
     * @return the header names
     */
    public Set<String> headers() {
      return headers;
    }

    /**
     * Whether an endpoint keeps this header on a local error of this code: {@code content-type},
     * {@code cache-control}, {@code pragma}, {@code www-authenticate} and the code's own {@link
     * #headers()}, compared case-insensitively.
     *
     * @param name a header name
     * @return true when the header may reach the response
     */
    public boolean allowsHeader(String name) {
      String lower = name.toLowerCase(Locale.ROOT);
      return RESPONSE_HEADERS.contains(lower) || headers.contains(lower);
    }

    @Override
    public String toString() {
      return value;
    }
  }

  /**
   * A code that {@code spec/errors.yaml} does not list, as another server sent it. The library
   * never emits one.
   *
   * @param value the code
   */
  record Other(String value) implements ErrorCode {
    /**
     * Creates an unknown code.
     *
     * @param value the code
     * @throws IllegalArgumentException if {@code value} is a {@link Standard} code, which must be
     *     parsed with {@link ErrorCode#of(String)}
     */
    public Other {
      if (Standard.BY_VALUE.containsKey(value)) {
        throw new IllegalArgumentException(value + " is a standard code: use ErrorCode.of");
      }
    }

    @Override
    public String toString() {
      return value;
    }
  }
}
