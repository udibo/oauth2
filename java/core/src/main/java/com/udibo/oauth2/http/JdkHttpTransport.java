package com.udibo.oauth2.http;

import java.net.http.HttpClient;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * An {@link HttpTransport} over a {@code java.net.http.HttpClient} the application builds, for
 * proxies, HTTP/2, mTLS or a custom {@code SSLContext}.
 *
 * <p>It applies the deadline to the whole exchange, stops reading a body past the limit, and
 * refuses a client that follows redirects. It does not refuse private networks: {@code HttpClient}
 * resolves names itself and offers no hook to check the address it connects to, so the application
 * owns the network policy of a client it supplies, as in the Go and Python ports.
 */
public final class JdkHttpTransport implements HttpTransport {
  private final HttpClient client;

  private JdkHttpTransport(HttpClient client) {
    this.client = client;
  }

  /**
   * A transport over a client.
   *
   * @param client a client built with {@code followRedirects(HttpClient.Redirect.NEVER)}, the
   *     default
   * @return the transport
   * @throws IllegalArgumentException when the client follows redirects
   */
  public static JdkHttpTransport of(HttpClient client) {
    if (client.followRedirects() != HttpClient.Redirect.NEVER) {
      throw new IllegalArgumentException("the HttpClient must not follow redirects");
    }
    return new JdkHttpTransport(client);
  }

  @Override
  public HttpResponse send(HttpRequest request, HttpLimits limits)
      throws HttpTransportException, InterruptedException {
    HttpTransport.checkTransportHeaders(request);
    long deadline = System.nanoTime() + limits.timeout().toNanos();
    java.net.http.HttpRequest.Builder builder =
        java.net.http.HttpRequest.newBuilder(request.uri())
            .timeout(limits.timeout())
            .method(
                request.method(),
                request.bodyLength() == 0
                    ? java.net.http.HttpRequest.BodyPublishers.noBody()
                    : java.net.http.HttpRequest.BodyPublishers.ofByteArray(request.body()));
    for (HttpHeaders.Field field : request.headers().fields()) {
      builder.header(field.name(), field.value());
    }
    CompletableFuture<java.net.http.HttpResponse<byte[]>> future;
    try {
      future = client.sendAsync(builder.build(), info -> bounded(info, limits.maxResponseBytes()));
    } catch (IllegalArgumentException e) {
      throw new HttpTransportException(
          HttpTransportException.Kind.REFUSED, "the HttpClient refused the request", e);
    }
    java.net.http.HttpResponse<byte[]> response;
    try {
      response = future.get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
    } catch (TimeoutException e) {
      future.cancel(true);
      throw new HttpTransportException(HttpTransportException.Kind.TIMEOUT, "request timed out", e);
    } catch (InterruptedException e) {
      future.cancel(true);
      throw e;
    } catch (ExecutionException e) {
      Throwable cause = e.getCause();
      if (cause instanceof TooLarge) {
        throw new HttpTransportException(
            HttpTransportException.Kind.RESPONSE_TOO_LARGE,
            "response exceeded " + limits.maxResponseBytes() + " bytes");
      }
      if (cause instanceof HttpTimeoutException) {
        throw new HttpTransportException(
            HttpTransportException.Kind.TIMEOUT, "request timed out", cause);
      }
      throw new HttpTransportException(HttpTransportException.Kind.FAILED, "request failed", cause);
    }
    HttpHeaders.Builder headers = HttpHeaders.builder();
    response
        .headers()
        .map()
        .forEach((name, values) -> {
          for (String value : values) {
            try {
              headers.add(name, value);
            } catch (IllegalArgumentException e) {
              // A pseudo-header or a malformed field is left out rather than relayed.
            }
          }
        });
    return HttpResponse.of(response.statusCode(), headers.build(), response.body());
  }

  private static java.net.http.HttpResponse.BodySubscriber<byte[]> bounded(
      java.net.http.HttpResponse.ResponseInfo info, int limit) {
    OptionalLong declared = info.headers().firstValueAsLong("content-length");
    return new BoundedSubscriber(limit, declared.isPresent() && declared.getAsLong() > limit);
  }

  /** The body was over the limit. */
  private static final class TooLarge extends Exception {
    private static final long serialVersionUID = 1L;

    TooLarge() {
      super("response too large", null, false, false);
    }
  }

  private static final class BoundedSubscriber
      implements java.net.http.HttpResponse.BodySubscriber<byte[]> {
    private final int limit;
    private final boolean refuse;
    private final CompletableFuture<byte[]> result = new CompletableFuture<>();
    private final List<byte[]> chunks = new ArrayList<>();
    private int size;
    private Flow.@org.jspecify.annotations.Nullable Subscription subscription;

    BoundedSubscriber(int limit, boolean refuse) {
      this.limit = limit;
      this.refuse = refuse;
    }

    @Override
    public CompletionStage<byte[]> getBody() {
      return result;
    }

    @Override
    public void onSubscribe(Flow.Subscription subscription) {
      this.subscription = subscription;
      if (refuse) {
        subscription.cancel();
        result.completeExceptionally(new TooLarge());
        return;
      }
      subscription.request(Long.MAX_VALUE);
    }

    @Override
    public void onNext(List<ByteBuffer> buffers) {
      if (result.isDone()) {
        return;
      }
      for (ByteBuffer buffer : buffers) {
        int remaining = buffer.remaining();
        if (remaining > limit - size) {
          Flow.Subscription held = subscription;
          if (held != null) {
            held.cancel();
          }
          result.completeExceptionally(new TooLarge());
          return;
        }
        byte[] chunk = new byte[remaining];
        buffer.get(chunk);
        chunks.add(chunk);
        size += remaining;
      }
    }

    @Override
    public void onError(Throwable throwable) {
      result.completeExceptionally(throwable);
    }

    @Override
    public void onComplete() {
      byte[] body = new byte[size];
      int offset = 0;
      for (byte[] chunk : chunks) {
        System.arraycopy(chunk, 0, body, offset, chunk.length);
        offset += chunk.length;
      }
      result.complete(body);
    }
  }
}
