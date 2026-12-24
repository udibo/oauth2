package com.udibo.oauth2.servlet;

import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.OutputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/**
 * Converts between Jakarta Servlet exchanges and the core's HTTP values, for {@link OAuth2Filter}
 * and other adapters built on the Servlet API, such as the Spring Boot starter.
 */
@SuppressWarnings("exports") // jakarta.servlet is provided by the container.
public final class ServletExchange {
  private static final Pattern TRAILING_DOT = Pattern.compile("(?:\\.|%2[Ee])(?::[0-9]*)?$");

  private ServletExchange() {}

  /**
   * The request as a {@link com.udibo.oauth2.ResourceServer} reads it: method, full URL and
   * headers, plus, when {@code formBodyTokens} is on, a form POST's {@code access_token}
   * parameters. Those are read through the container's parameter parsing (so the application can
   * still read its parameters), only without an {@code Authorization} header, and only for a
   * declared length of at most {@code maxFormBytes}.
   *
   * @param request the servlet request
   * @param formBodyTokens whether to read form body tokens
   * @param maxFormBytes the largest form body to read them from
   * @return the request
   * @throws OAuth2Exception {@code invalid_request} when the request URL is malformed, or its host
   *     name ends in a dot, so handlers see one spelling of their host
   */
  public static HttpRequest request(
      HttpServletRequest request, boolean formBodyTokens, int maxFormBytes) {
    StringBuffer url = request.getRequestURL();
    String query = request.getQueryString();
    if (query != null) {
      url.append('?').append(query);
    }
    URI uri;
    try {
      uri = new URI(url.toString());
    } catch (URISyntaxException e) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_REQUEST, "the request URL is malformed");
    }
    String authority = uri.getRawAuthority();
    if (authority != null && TRAILING_DOT.matcher(authority).find()) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.INVALID_REQUEST, "the request host ends in a dot");
    }
    HttpRequest.Builder b = HttpRequest.builder(request.getMethod(), uri);
    for (String name : Collections.list(request.getHeaderNames())) {
      for (String value : Collections.list(request.getHeaders(name))) {
        b.header(name, value);
      }
    }
    if (formBodyTokens) {
      String body = accessTokenBody(request, maxFormBytes);
      if (body != null) {
        b.body(body);
      }
    }
    return b.build();
  }

  /**
   * The request with its body, as the authorization server's endpoints read it: method, full URL,
   * headers, and the body read up to one byte past {@code maxBodyBytes}, so a larger one keeps a
   * length the endpoint refuses without the rest being buffered.
   *
   * @param request the servlet request
   * @param maxBodyBytes the endpoint's body limit
   * @return the request
   * @throws OAuth2Exception {@code invalid_request} when the request URL is malformed, or its host
   *     name ends in a dot, so handlers see one spelling of their host
   * @throws IOException when reading the body fails
   */
  public static HttpRequest request(HttpServletRequest request, int maxBodyBytes)
      throws IOException {
    HttpRequest head = request(request, false, 0);
    byte[] body = request.getInputStream().readNBytes(maxBodyBytes + 1);
    return body.length == 0 ? head : head.toBuilder().body(body).build();
  }

  /**
   * Writes an endpoint's response: its status, its headers, and its body unless {@code head}.
   *
   * @param answer the endpoint's response
   * @param response a response that has not been committed
   * @param head whether the request was {@code HEAD}, which gets no body
   * @throws IOException when writing fails
   */
  public static void write(HttpResponse answer, HttpServletResponse response, boolean head)
      throws IOException {
    response.setStatus(answer.status());
    for (HttpHeaders.Field field : answer.headers().fields()) {
      response.addHeader(field.name(), field.value());
    }
    byte[] body = answer.body();
    if (head || body.length == 0) {
      return;
    }
    response.setContentLength(body.length);
    OutputStream stream = response.getOutputStream();
    stream.write(body);
    stream.flush();
  }

  private static @Nullable String accessTokenBody(HttpServletRequest request, int maxFormBytes) {
    if (!request.getMethod().equals("POST") || request.getHeader("Authorization") != null) {
      return null;
    }
    String type = request.getContentType();
    long length = request.getContentLengthLong();
    if (type == null
        || !type.toLowerCase(Locale.ROOT).startsWith("application/x-www-form-urlencoded")
        || length <= 0
        || length > maxFormBytes) {
      return null;
    }
    String[] values = request.getParameterValues("access_token");
    if (values == null) {
      return null;
    }
    StringBuilder body = new StringBuilder();
    for (String value : values) {
      if (body.length() > 0) {
        body.append('&');
      }
      body.append("access_token=").append(URLEncoder.encode(value, StandardCharsets.UTF_8));
    }
    return body.toString();
  }

  /**
   * Writes a refusal: its status, its headers (each replacing any earlier value), and its body in
   * {@code format}.
   *
   * @param error the refusal
   * @param response a response that has not been committed
   * @param format the body format
   * @throws IllegalStateException when the response is already committed
   * @throws IOException when writing fails
   */
  public static void write(OAuth2Exception error, HttpServletResponse response, ErrorFormat format)
      throws IOException {
    if (format == ErrorFormat.PROBLEM_DETAILS) {
      com.udibo.httperror.servlet.ServletProblems.write(error, response);
      return;
    }
    if (response.isCommitted()) {
      throw new IllegalStateException("the response is already committed");
    }
    response.resetBuffer();
    response.setStatus(error.status());
    for (Map.Entry<String, List<String>> field : error.headers().map().entrySet()) {
      boolean first = true;
      for (String value : field.getValue()) {
        if (first) {
          response.setHeader(field.getKey(), value);
          first = false;
        } else {
          response.addHeader(field.getKey(), value);
        }
      }
    }
    byte[] body = error.toOAuth2JsonBytes();
    response.setContentType(OAuth2Exception.OAUTH2_MEDIA_TYPE);
    response.setContentLength(body.length);
    OutputStream stream = response.getOutputStream();
    stream.write(body);
    stream.flush();
  }
}
