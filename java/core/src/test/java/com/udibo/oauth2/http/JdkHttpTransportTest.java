package com.udibo.oauth2.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class JdkHttpTransportTest {
  private static final HttpLimits LIMITS = new HttpLimits(Duration.ofSeconds(5), 16);
  private final CountDownLatch release = new CountDownLatch(1);
  private HttpServer server;
  private HttpClient client;
  private JdkHttpTransport transport;

  @BeforeEach
  void start() throws IOException {
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
    server.createContext(
        "/echo",
        exchange -> {
          byte[] in = exchange.getRequestBody().readAllBytes();
          String reply =
              exchange.getRequestMethod()
                  + " "
                  + exchange.getRequestHeaders().getFirst("X-Test")
                  + " "
                  + new String(in, StandardCharsets.UTF_8);
          byte[] out = reply.getBytes(StandardCharsets.UTF_8);
          exchange.getResponseHeaders().add("X-Reply", "yes");
          exchange.sendResponseHeaders(201, out.length);
          exchange.getResponseBody().write(out);
          exchange.close();
        });
    server.createContext(
        "/redirect",
        exchange -> {
          exchange.getResponseHeaders().add("Location", "/echo");
          exchange.sendResponseHeaders(302, -1);
          exchange.close();
        });
    server.createContext(
        "/large",
        exchange -> {
          exchange.sendResponseHeaders(200, 17);
          exchange.getResponseBody().write(new byte[17]);
          exchange.close();
        });
    server.createContext(
        "/chunked",
        exchange -> {
          exchange.sendResponseHeaders(200, 0);
          try (OutputStream body = exchange.getResponseBody()) {
            for (int i = 0; i < 4; i++) {
              body.write(new byte[8]);
              body.flush();
            }
          } catch (IOException e) {
            // The client stopped reading.
          }
          exchange.close();
        });
    server.createContext(
        "/exact",
        exchange -> {
          exchange.sendResponseHeaders(200, 0);
          exchange.getResponseBody().write(new byte[16]);
          exchange.close();
        });
    server.createContext(
        "/slow",
        exchange -> {
          try {
            release.await(10, TimeUnit.SECONDS);
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
          }
          exchange.sendResponseHeaders(200, -1);
          exchange.close();
        });
    server.start();
    client = HttpClient.newBuilder().executor(Executors.newVirtualThreadPerTaskExecutor()).build();
    transport = JdkHttpTransport.of(client);
  }

  @AfterEach
  void stop() {
    release.countDown();
    server.stop(0);
    client.close();
  }

  private URI uri(String path) {
    return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + path);
  }

  @Test
  void sendsTheRequestAndReturnsTheResponse() throws Exception {
    HttpResponse response =
        transport.send(
            HttpRequest.builder("POST", uri("/echo")).header("X-Test", "t").body("hi").build(),
            new HttpLimits(Duration.ofSeconds(5), 100));
    assertEquals(201, response.status());
    assertEquals("POST t hi", response.bodyText());
    assertEquals("yes", response.headers().first("x-reply").orElseThrow());
    assertEquals(
        "GET null ",
        transport
            .send(HttpRequest.get(uri("/echo")), new HttpLimits(Duration.ofSeconds(5), 100))
            .bodyText());
  }

  @Test
  void returnsARedirectWithoutFollowingIt() throws Exception {
    HttpResponse response = transport.send(HttpRequest.get(uri("/redirect")), LIMITS);
    assertEquals(302, response.status());
    assertEquals("/echo", response.headers().first("location").orElseThrow());
  }

  @Test
  void refusesAClientThatFollowsRedirects() {
    try (HttpClient following =
        HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build()) {
      assertThrows(IllegalArgumentException.class, () -> JdkHttpTransport.of(following));
    }
  }

  @Test
  void stopsReadingPastTheLimit() throws Exception {
    for (String path : new String[] {"/large", "/chunked"}) {
      HttpTransportException e =
          assertThrows(
              HttpTransportException.class,
              () -> transport.send(HttpRequest.get(uri(path)), LIMITS));
      assertEquals(HttpTransportException.Kind.RESPONSE_TOO_LARGE, e.kind(), path);
    }
    assertEquals(16, transport.send(HttpRequest.get(uri("/exact")), LIMITS).bodyLength());
  }

  @Test
  void timesOutTheWholeExchange() {
    long start = System.nanoTime();
    HttpTransportException e =
        assertThrows(
            HttpTransportException.class,
            () ->
                transport.send(
                    HttpRequest.get(uri("/slow")), new HttpLimits(Duration.ofMillis(200), 16)));
    assertEquals(HttpTransportException.Kind.TIMEOUT, e.kind());
    assertTrue(System.nanoTime() - start < TimeUnit.SECONDS.toNanos(5));
  }

  @Test
  void reportsAnUnreachableServerAsFailed() throws Exception {
    URI closed = uri("/echo");
    server.stop(0);
    HttpTransportException e =
        assertThrows(
            HttpTransportException.class, () -> transport.send(HttpRequest.get(closed), LIMITS));
    assertEquals(HttpTransportException.Kind.FAILED, e.kind());
    assertEquals("request failed", e.getMessage());
  }

  @Test
  void refusesTransportHeaders() {
    HttpTransportException e =
        assertThrows(
            HttpTransportException.class,
            () ->
                transport.send(
                    HttpRequest.builder("GET", uri("/echo")).header("Host", "evil").build(),
                    LIMITS));
    assertEquals(HttpTransportException.Kind.REFUSED, e.kind());
  }

  @Test
  void interruptionCancels() throws Exception {
    Thread.currentThread().interrupt();
    assertThrows(
        InterruptedException.class, () -> transport.send(HttpRequest.get(uri("/slow")), LIMITS));
    assertTrue(!Thread.currentThread().isInterrupted());
  }
}
