package com.udibo.oauth2;

import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.HttpTransportException;
import com.udibo.oauth2.http.SocketHttpTransport;
import com.udibo.oauth2.internal.Json;
import java.net.URI;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * Asks a check endpoint for a fresh authorization decision about a token's subject (TypeScript's
 * {@code checkPermissions}). The request is a {@code POST} of {@code {"permissions": [...],
 * "resource": {...}}} with the token as a bearer credential, sent only to the configured endpoint,
 * redirects refused.
 *
 * <p>The answer must hold {@code spec/check.yaml}: a JSON object with a non-empty {@code subject},
 * the asked {@code resource} echoed (or none when none was asked), and a boolean in {@code results}
 * for every asked permission. Anything else is an upstream {@code server_error}; a {@code 5xx} or
 * transport failure is an upstream {@code temporarily_unavailable}.
 */
public final class PermissionChecker {
  /** Largest answer read, 64 KiB. */
  public static final int MAX_ANSWER_BYTES = 64 * 1024;

  private final String endpoint;
  private final HttpTransport transport;
  private final Duration timeout;

  private PermissionChecker(String endpoint, HttpTransport transport, Duration timeout) {
    this.endpoint = endpoint;
    this.transport = transport;
    this.timeout = timeout;
  }

  /**
   * A builder for a checker that asks {@code endpoint}, trusted configuration.
   *
   * @param endpoint the check endpoint's HTTPS URL
   * @return the builder
   */
  public static Builder builder(String endpoint) {
    return new Builder(endpoint);
  }

  /**
   * Asks about permissions.
   *
   * @param accessToken the subject's access token
   * @param permissions the permissions to decide, at least one, none empty
   * @param resource the resource they concern, or {@code null} for the credential's own scope
   * @return the decision
   * @throws IllegalArgumentException when the token or a permission is empty, or none is given
   * @throws UpstreamOAuth2Exception when the endpoint fails or its answer breaks the rules
   * @throws InterruptedException when the thread is interrupted
   */
  public CheckPermissionsResult check(
      Secret accessToken, List<String> permissions, @Nullable CheckResource resource)
      throws InterruptedException {
    if (accessToken.isEmpty() || permissions.isEmpty() || permissions.contains("")) {
      throw new IllegalArgumentException("a check needs a credential and non-empty permissions");
    }
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("permissions", List.copyOf(permissions));
    if (resource != null) {
      body.put("resource", Map.of("type", resource.type(), "id", resource.id()));
    }
    HttpRequest request =
        HttpRequest.builder("POST", URI.create(endpoint))
            .header("Authorization", "Bearer " + accessToken.expose())
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .body(Json.write(body))
            .build();
    HttpResponse response;
    try {
      response = transport.send(request, new HttpLimits(timeout, MAX_ANSWER_BYTES));
    } catch (InterruptedException e) {
      throw e;
    } catch (HttpTransportException e) {
      ErrorCode code =
          e.kind() == HttpTransportException.Kind.REFUSED
                  || e.kind() == HttpTransportException.Kind.RESPONSE_TOO_LARGE
              ? ErrorCode.Standard.SERVER_ERROR
              : ErrorCode.Standard.TEMPORARILY_UNAVAILABLE;
      throw new UpstreamOAuth2Exception(code, "the check endpoint failed", null, e);
    } catch (Exception e) {
      throw new UpstreamOAuth2Exception(
          ErrorCode.Standard.TEMPORARILY_UNAVAILABLE, "the check endpoint failed", null, e);
    }
    if (response.status() >= 400) {
      int status = response.status();
      List<String> delays = response.headers().all("Retry-After");
      int seconds =
          delays.size() == 1 && delays.get(0).matches("[0-9]{1,9}")
              ? Integer.parseInt(delays.get(0))
              : -1;
      String identifier = null;
      try {
        if (Json.parse(response.body()) instanceof Map<?, ?> fields
            && fields.get("error") instanceof String text
            && text.matches("[A-Za-z0-9_.-]{1,128}")) {
          identifier = text;
        }
      } catch (IllegalArgumentException ignored) {
        // Preserve the HTTP status even if the error body is malformed.
      }
      throw new UpstreamOAuth2Exception(
          status >= 500
              ? ErrorCode.Standard.TEMPORARILY_UNAVAILABLE
              : ErrorCode.Standard.SERVER_ERROR,
          "the check endpoint answered " + status,
          null,
          null,
          status,
          identifier,
          seconds);
    }
    if (response.status() < 200 || response.status() >= 300) {
      throw malformed("refused the request: HTTP " + response.status());
    }
    Object answer;
    try {
      answer = Json.parse(response.body());
    } catch (IllegalArgumentException e) {
      throw malformed("is not JSON");
    }
    return readAnswer(answer, permissions, resource);
  }

  /** Applies spec/check.yaml to a parsed answer. */
  static CheckPermissionsResult readAnswer(
      @Nullable Object answer, List<String> permissions, @Nullable CheckResource asked) {
    if (!(answer instanceof Map<?, ?> fields)) {
      throw malformed("is not an object");
    }
    if (!(fields.get("subject") instanceof String subject) || subject.isEmpty()) {
      throw malformed("has no subject");
    }
    Object answered = fields.get("resource");
    boolean same =
        asked == null
            ? answered == null
            : answered instanceof Map<?, ?> r
                && asked.type().equals(r.get("type"))
                && asked.id().equals(r.get("id"));
    if (!same) {
      throw malformed("covers a different resource than the one asked about");
    }
    if (!(fields.get("results") instanceof Map<?, ?> answers)) {
      throw malformed("has no results object");
    }
    Map<String, Boolean> results = new LinkedHashMap<>();
    for (String permission : permissions) {
      if (!(answers.get(permission) instanceof Boolean held)) {
        throw malformed("has no true or false result for an asked permission");
      }
      results.put(permission, held);
    }
    return new CheckPermissionsResult(subject, asked, results);
  }

  private static UpstreamOAuth2Exception malformed(String message) {
    return new UpstreamOAuth2Exception(
        ErrorCode.Standard.SERVER_ERROR, "the check endpoint's answer " + message, null, null);
  }

  @Override
  public String toString() {
    return "PermissionChecker[" + endpoint + "]";
  }

  /** Builds a {@link PermissionChecker}. */
  public static final class Builder {
    private final String endpoint;
    private @Nullable HttpTransport transport;
    private Duration timeout = DirectClient.DEFAULT_REQUEST_TIMEOUT;
    private boolean allowLoopbackHttp;
    private boolean allowPrivateNetwork;

    private Builder(String endpoint) {
      this.endpoint = endpoint;
    }

    /**
     * The transport. Defaults to {@link SocketHttpTransport}, which refuses private networks.
     *
     * @param transport the transport
     * @return this builder
     */
    public Builder transport(HttpTransport transport) {
      this.transport = transport;
      return this;
    }

    /**
     * The request deadline; {@link DirectClient#DEFAULT_REQUEST_TIMEOUT} by default.
     *
     * @param timeout the deadline, positive
     * @return this builder
     */
    public Builder timeout(Duration timeout) {
      this.timeout = timeout;
      return this;
    }

    /**
     * Allows {@code http} to a literal loopback address, for tests.
     *
     * @param allow whether to allow it
     * @return this builder
     */
    public Builder allowLoopbackHttp(boolean allow) {
      this.allowLoopbackHttp = allow;
      return this;
    }

    /**
     * Lets the default transport reach private networks, for an endpoint inside one.
     *
     * @param allow whether to allow it
     * @return this builder
     */
    public Builder allowPrivateNetwork(boolean allow) {
      this.allowPrivateNetwork = allow;
      return this;
    }

    /**
     * Builds the checker.
     *
     * @return the checker
     * @throws IllegalArgumentException when the endpoint is unsafe or the timeout is not positive
     */
    public PermissionChecker build() {
      DirectClient.checkEndpoint(endpoint, allowLoopbackHttp);
      if (!timeout.isPositive()) {
        throw new IllegalArgumentException("the timeout must be positive");
      }
      HttpTransport chosen = transport;
      if (chosen == null) {
        chosen = SocketHttpTransport.builder().allowPrivateNetwork(allowPrivateNetwork).build();
      }
      return new PermissionChecker(endpoint, chosen, timeout);
    }
  }
}
