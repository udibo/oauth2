package com.udibo.oauth2.http;

import java.util.Locale;
import java.util.Set;

/**
 * Sends the library's outbound HTTP: discovery and JWKS fetches, token introspection and the
 * client's calls to an authorization server. An application chooses the transport; {@link
 * JdkHttpTransport} adapts a {@code java.net.http.HttpClient}, and a test double or a client with
 * mTLS or retries works by implementing this interface.
 *
 * <p>An implementation must:
 *
 * <ul>
 *   <li>never follow a redirect: return the {@code 3xx} response as it is, since the request may
 *       carry a credential that must not reach the host a {@code Location} names;
 *   <li>give up once {@link HttpLimits#timeout()} has passed, counting the connect and the whole
 *       body, and throw {@link HttpTransportException.Kind#TIMEOUT};
 *   <li>stop reading a body past {@link HttpLimits#maxResponseBytes()} and throw {@link
 *       HttpTransportException.Kind#RESPONSE_TOO_LARGE}, whether or not it has a {@code
 *       Content-Length};
 *   <li>set {@code Host}, {@code Content-Length} and {@code Connection} itself: {@link
 *       #TRANSPORT_HEADERS} never come from the request;
 *   <li>treat interruption as cancellation: stop and throw {@link InterruptedException}.
 * </ul>
 *
 * <p>A transport that is given URLs an attacker can influence should refuse private networks as
 * {@link PrivateNetwork} describes, checking the address it actually connects to.
 */
@FunctionalInterface
public interface HttpTransport {
  /**
   * Header fields a transport sets itself; a request that carries one is refused.
   *
   * <p>Lower case.
   */
  Set<String> TRANSPORT_HEADERS =
      Set.of(
          "connection",
          "content-length",
          "expect",
          "host",
          "keep-alive",
          "proxy-connection",
          "te",
          "trailer",
          "transfer-encoding",
          "upgrade");

  /**
   * Sends a request within limits and returns the response, whatever its status, with its whole
   * body.
   *
   * @param request the request
   * @param limits the deadline and the largest body to read
   * @return the response
   * @throws HttpTransportException when the transport times out, refuses the request, finds the
   *     body too large or cannot complete the exchange
   * @throws InterruptedException when the calling thread is interrupted
   * @throws Exception any other failure, which the library reports as the server being unavailable
   */
  HttpResponse send(HttpRequest request, HttpLimits limits) throws Exception;

  /**
   * Refuses a request that sets one of {@link #TRANSPORT_HEADERS}.
   *
   * @param request the request
   * @throws HttpTransportException of kind {@link HttpTransportException.Kind#REFUSED} naming the
   *     header
   */
  static void checkTransportHeaders(HttpRequest request) throws HttpTransportException {
    for (HttpHeaders.Field field : request.headers().fields()) {
      if (TRANSPORT_HEADERS.contains(field.name().toLowerCase(Locale.ROOT))) {
        throw new HttpTransportException(
            HttpTransportException.Kind.REFUSED,
            "the transport sets the " + field.name() + " header itself");
      }
    }
  }
}
