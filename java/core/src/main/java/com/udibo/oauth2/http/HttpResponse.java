package com.udibo.oauth2.http;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;

/**
 * An immutable HTTP response: what an {@link HttpTransport} returns and what the core gives a
 * framework adapter to write (root {@code PORTING.md} rule 17). The body is copied in and out.
 * {@link #toString()} leaves out header values and the body.
 */
public final class HttpResponse {
  private final int status;
  private final HttpHeaders headers;
  private final byte[] body;

  private HttpResponse(int status, HttpHeaders headers, byte[] body) {
    this.status = status;
    this.headers = headers;
    this.body = body;
  }

  /**
   * A response.
   *
   * @param status the status code, 100 to 599
   * @param headers the header fields
   * @param body the body bytes, copied
   * @return the response
   * @throws IllegalArgumentException for a status outside 100 to 599
   */
  public static HttpResponse of(int status, HttpHeaders headers, byte[] body) {
    if (status < 100 || status > 599) {
      throw new IllegalArgumentException("status out of range");
    }
    return new HttpResponse(status, headers, body.clone());
  }

  /**
   * A response with a UTF-8 text body.
   *
   * @param status the status code, 100 to 599
   * @param headers the header fields
   * @param body the body text
   * @return the response
   * @throws IllegalArgumentException for a status outside 100 to 599
   */
  public static HttpResponse of(int status, HttpHeaders headers, String body) {
    return of(status, headers, body.getBytes(StandardCharsets.UTF_8));
  }

  /**
   * The status code.
   *
   * @return 100 to 599
   */
  public int status() {
    return status;
  }

  /**
   * The header fields.
   *
   * @return the headers
   */
  public HttpHeaders headers() {
    return headers;
  }

  /**
   * The body.
   *
   * @return a copy of the body bytes
   */
  public byte[] body() {
    return body.clone();
  }

  /**
   * The body decoded as UTF-8, with malformed input replaced.
   *
   * @return the body text
   */
  public String bodyText() {
    return new String(body, StandardCharsets.UTF_8);
  }

  /**
   * The body's length.
   *
   * @return the number of body bytes
   */
  public int bodyLength() {
    return body.length;
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof HttpResponse response
        && status == response.status
        && headers.equals(response.headers)
        && Arrays.equals(body, response.body);
  }

  @Override
  public int hashCode() {
    return Objects.hash(status, headers, Arrays.hashCode(body));
  }

  /**
   * The status, the header names and the body length.
   *
   * @return text safe to log
   */
  @Override
  public String toString() {
    return "HttpResponse[" + status + ", " + headers + ", " + body.length + " bytes]";
  }
}
