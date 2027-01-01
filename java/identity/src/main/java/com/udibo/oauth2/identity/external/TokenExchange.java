package com.udibo.oauth2.identity.external;

import static com.udibo.oauth2.identity.external.ExternalShared.MAX_PROVIDER_RESPONSE_BYTES;
import static com.udibo.oauth2.identity.external.ExternalShared.describe;
import static com.udibo.oauth2.identity.external.ExternalShared.errorBodySuffix;
import static com.udibo.oauth2.identity.external.ExternalShared.formEncode;
import static com.udibo.oauth2.identity.external.ExternalShared.isSuccess;
import static com.udibo.oauth2.identity.external.ExternalShared.limits;
import static com.udibo.oauth2.identity.external.ExternalShared.sanitizeProviderText;

import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.HttpTransportException;
import com.udibo.oauth2.internal.Json;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import org.jspecify.annotations.Nullable;

/**
 * The {@code authorization_code} exchange the plain OAuth 2.0 connectors post through. Every
 * failure is {@code provider_error}; a redirect is refused, never followed, so the client
 * credentials never reach another host.
 */
final class TokenExchange {
  private static final List<String> CREDENTIAL_PARAMS =
      List.of("client_secret", "code", "code_verifier");

  private TokenExchange() {}

  /** The value of the required field, non-empty, and the whole token response. */
  record Result(String value, Map<String, @Nullable Object> raw) {}

  private record Reported(String code, String description, String uri) {}

  private static @Nullable Reported reportedError(@Nullable Object value, SentCredentials sent) {
    if (!(value instanceof Map<?, ?> object)) {
      return null;
    }
    String code = text(object, "error", sent);
    if (code.isEmpty()) {
      return null;
    }
    String description = text(object, "error_description", sent);
    String uri = text(object, "error_uri", sent);
    return new Reported(
        code,
        description.isEmpty() ? "" : " (" + description + ")",
        uri.isEmpty() ? "" : " [" + uri + "]");
  }

  private static String text(Map<?, ?> object, String name, SentCredentials sent) {
    return sanitizeProviderText(sent.redact(object.get(name) instanceof String text ? text : ""));
  }

  private static String describeJsonValue(@Nullable Object value) {
    if (value == null) {
      return "JSON null";
    }
    if (value instanceof List<?>) {
      return "a JSON array";
    }
    if (value instanceof Boolean) {
      return "a JSON boolean";
    }
    if (value instanceof Number) {
      return "a JSON number";
    }
    if (value instanceof String) {
      return "a JSON string";
    }
    return "a JSON object";
  }

  private static String describeMediaType(HttpResponse response) {
    @Nullable String header = response.headers().first("content-type").orElse(null);
    String mediaType = header == null ? "" : sanitizeProviderText(header.split(";", -1)[0]);
    return mediaType.isEmpty() ? "a response" : "a \"" + mediaType + "\" response";
  }

  /**
   * Posts the code and answers a token response known to be a JSON object carrying the required
   * field.
   *
   * @param transport the transport
   * @param provider the connector id
   * @param displayName the connector name for messages
   * @param endpoint the token endpoint
   * @param authorization the {@code Authorization} header of a client that authenticates there
   *     rather than in {@code form}
   * @param form the form to post, with any client authentication it carries
   * @param requiredField the field the connector cannot go on without
   * @param httpErrorHint the advice after an HTTP error
   * @param tokenErrorHint the advice for a reported error code, or {@code null} for none
   */
  static Result run(
      HttpTransport transport,
      String provider,
      String displayName,
      String endpoint,
      @Nullable String authorization,
      List<Map.Entry<String, String>> form,
      String requiredField,
      String httpErrorHint,
      Function<@Nullable String, String> tokenErrorHint)
      throws ExternalAuthException, InterruptedException {
    HttpRequest request;
    try {
      HttpRequest.Builder builder =
          HttpRequest.builder("POST", URI.create(endpoint))
              .header("accept", "application/json")
              .header("content-type", "application/x-www-form-urlencoded")
              .body(formEncode(form));
      if (authorization != null) {
        builder.header("authorization", authorization);
      }
      request = builder.build();
    } catch (IllegalArgumentException e) {
      throw fail(
          provider,
          "the "
              + displayName
              + " token endpoint \""
              + endpoint
              + "\" is not a valid URL ("
              + describe(e)
              + ").",
          e);
    }
    SentCredentials sent = new SentCredentials().withBasic(authorization);
    for (Map.Entry<String, String> field : form) {
      if (CREDENTIAL_PARAMS.contains(field.getKey())) {
        sent.with(field.getValue());
      }
    }
    HttpResponse response;
    try {
      response = transport.send(request, limits());
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      if (e instanceof HttpTransportException transportError
          && transportError.kind() == HttpTransportException.Kind.RESPONSE_TOO_LARGE) {
        throw fail(
            provider,
            "the "
                + displayName
                + " token endpoint response exceeded "
                + MAX_PROVIDER_RESPONSE_BYTES
                + " bytes — refusing to parse a token response this large.",
            e);
      }
      throw fail(
          provider,
          "could not reach the "
              + displayName
              + " token endpoint ("
              + sanitizeProviderText(sent.redact(describe(e)))
              + "). Try again.",
          sent.quotedIn(e) ? null : e);
    }
    int status = response.status();
    if (status >= 300 && status <= 399) {
      throw fail(
          provider,
          "token endpoint answered with a redirect (HTTP "
              + status
              + "), which this exchange refuses to follow — replaying the client credentials to"
              + " another host would leak them. Point the connector at the "
              + displayName
              + " token endpoint directly.",
          null);
    }
    if (!isSuccess(status)) {
      Reported reported = reportedError(tryParse(response.body()), sent);
      if (reported != null) {
        throw fail(
            provider,
            "token endpoint responded with HTTP "
                + status
                + ": \""
                + reported.code()
                + "\""
                + reported.description()
                + reported.uri()
                + ". "
                + tokenErrorHint.apply(reported.code())
                + " "
                + httpErrorHint,
            null);
      }
      throw fail(
          provider,
          "token endpoint responded with HTTP "
              + status
              + errorBodySuffix(response.body(), sent)
              + ". "
              + httpErrorHint,
          null);
    }
    Object parsed;
    try {
      parsed = Json.parse(response.body());
    } catch (Json.JsonException e) {
      throw fail(
          provider,
          "the "
              + displayName
              + " token endpoint returned "
              + describeMediaType(response)
              + " that was not valid JSON ("
              + describe(e)
              + ").",
          e);
    }
    if (!(parsed instanceof Map<?, ?>)) {
      throw fail(
          provider,
          "the "
              + displayName
              + " token endpoint returned "
              + describeJsonValue(parsed)
              + " where a JSON object was required.",
          null);
    }
    @SuppressWarnings("unchecked")
    Map<String, @Nullable Object> object = (Map<String, @Nullable Object>) parsed;
    Reported reported = reportedError(object, sent);
    String value = object.get(requiredField) instanceof String text ? text : "";
    if (reported == null && !value.isEmpty()) {
      return new Result(value, object);
    }
    String code = reported == null ? "missing " + requiredField : reported.code();
    throw fail(
        provider,
        "token exchange failed: \""
            + code
            + "\""
            + (reported == null ? "" : reported.description())
            + (reported == null ? "" : reported.uri())
            + ". "
            + tokenErrorHint.apply(reported == null ? null : reported.code()),
        null);
  }

  private static @Nullable Object tryParse(byte[] body) {
    try {
      return Json.parse(body);
    } catch (Json.JsonException e) {
      return null;
    }
  }

  private static ExternalAuthException fail(
      String provider, String message, @Nullable Throwable cause) {
    return new ExternalAuthException(
        provider, ExternalAuthErrorCode.PROVIDER_ERROR, message, cause);
  }
}
