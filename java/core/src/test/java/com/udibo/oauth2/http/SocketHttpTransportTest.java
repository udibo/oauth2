package com.udibo.oauth2.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SocketHttpTransportTest {
  private static final HttpLimits LIMITS = new HttpLimits(Duration.ofSeconds(5), 16);
  private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();
  private static SSLContext serverTls;
  private static SSLContext clientTls;

  private final List<ServerSocket> servers = new ArrayList<>();
  private final List<String> requests = new CopyOnWriteArrayList<>();
  private final List<String> serverNames = new CopyOnWriteArrayList<>();

  @BeforeAll
  static void certificates(@TempDir Path dir) throws Exception {
    Path store = dir.resolve("server.p12");
    Process keytool =
        new ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair",
                "-keystore",
                store.toString(),
                "-storetype",
                "PKCS12",
                "-storepass",
                "changeit",
                "-alias",
                "server",
                "-keyalg",
                "EC",
                "-groupname",
                "secp256r1",
                "-dname",
                "CN=as.test",
                "-validity",
                "2",
                "-ext",
                "SAN=dns:as.test,ip:127.0.0.1")
            .redirectErrorStream(true)
            .start();
    String output = new String(keytool.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    assertEquals(0, keytool.waitFor(), output);
    KeyStore keys = KeyStore.getInstance("PKCS12");
    try (InputStream in = Files.newInputStream(store)) {
      keys.load(in, "changeit".toCharArray());
    }
    KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
    kmf.init(keys, "changeit".toCharArray());
    serverTls = SSLContext.getInstance("TLS");
    serverTls.init(kmf.getKeyManagers(), null, null);
    KeyStore trust = KeyStore.getInstance("PKCS12");
    trust.load(null, null);
    trust.setCertificateEntry("server", keys.getCertificate("server"));
    TrustManagerFactory tmf =
        TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    tmf.init(trust);
    clientTls = SSLContext.getInstance("TLS");
    clientTls.init(null, tmf.getTrustManagers(), null);
  }

  @AfterEach
  void stop() throws IOException {
    for (ServerSocket server : servers) {
      server.close();
    }
  }

  /** Serves each connection with the given raw response after reading the request. */
  private int serve(boolean tls, String response) throws IOException {
    return serve(tls, response.getBytes(StandardCharsets.ISO_8859_1), 0);
  }

  private int serve(boolean tls, byte[] response, long delayMillis) throws IOException {
    ServerSocket server =
        tls
            ? serverTls.getServerSocketFactory().createServerSocket(0, 50, LOOPBACK)
            : new ServerSocket(0, 50, LOOPBACK);
    servers.add(server);
    Thread.ofVirtual()
        .start(() -> {
          while (!server.isClosed()) {
            try (Socket socket = server.accept()) {
              if (socket instanceof SSLSocket ssl) {
                ssl.startHandshake();
              }
              requests.add(readRequest(socket.getInputStream()));
              if (socket instanceof SSLSocket ssl
                  && ssl.getSession() instanceof javax.net.ssl.ExtendedSSLSession session) {
                session
                    .getRequestedServerNames()
                    .forEach(n -> serverNames.add(((SNIHostName) n).getAsciiName()));
              }
              if (delayMillis > 0) {
                Thread.sleep(delayMillis);
              }
              socket.getOutputStream().write(response);
              socket.getOutputStream().flush();
            } catch (IOException | InterruptedException e) {
              // The client went away or the test ended.
            }
          }
        });
    return server.getLocalPort();
  }

  private static String readRequest(InputStream in) throws IOException {
    ByteArrayOutputStream head = new ByteArrayOutputStream();
    int matched = 0;
    while (matched < 4) {
      int b = in.read();
      if (b < 0) {
        break;
      }
      head.write(b);
      matched = (b == "\r\n\r\n".charAt(matched)) ? matched + 1 : (b == '\r' ? 1 : 0);
    }
    String text = head.toString(StandardCharsets.ISO_8859_1);
    int length = 0;
    for (String line : text.split("\r\n", -1)) {
      if (line.toLowerCase(java.util.Locale.ROOT).startsWith("content-length:")) {
        length = Integer.parseInt(line.substring(15).strip());
      }
    }
    return text + new String(in.readNBytes(length), StandardCharsets.UTF_8);
  }

  private static SocketHttpTransport open() {
    return SocketHttpTransport.builder().allowPrivateNetwork(true).sslContext(clientTls).build();
  }

  private static HttpTransportException failure(
      SocketHttpTransport transport, HttpRequest request, HttpLimits limits) {
    return assertThrows(HttpTransportException.class, () -> transport.send(request, limits));
  }

  @Test
  void sendsHttp11AndReadsContentLength() throws Exception {
    int port = serve(false, "HTTP/1.1 201 Created\r\nX-Reply: yes\r\nContent-Length: 2\r\n\r\nok");
    HttpResponse response =
        open()
            .send(
                HttpRequest.builder("POST", URI.create("http://127.0.0.1:" + port + "/token?a=b"))
                    .header("Accept", "application/json")
                    .body("grant_type=x")
                    .build(),
                LIMITS);
    assertEquals(201, response.status());
    assertEquals("ok", response.bodyText());
    assertEquals("yes", response.headers().first("x-reply").orElseThrow());
    assertEquals(
        "POST /token?a=b HTTP/1.1\r\nHost: 127.0.0.1:"
            + port
            + "\r\nAccept: application/json\r\nContent-Length: 12\r\nConnection: close\r\n\r\n"
            + "grant_type=x",
        requests.get(0));
  }

  @Test
  void sendsSmallWritesWithoutWaitingForAnAcknowledgement() throws Exception {
    int port = serve(false, "");
    long deadline = System.nanoTime() + LIMITS.timeout().toNanos();
    try (Socket socket = SocketHttpTransport.connect(List.of(LOOPBACK), port, deadline)) {
      assertTrue(socket.getTcpNoDelay());
    }
  }

  @Test
  void readsChunkedBodiesAndSkipsInterimResponses() throws Exception {
    String interim = "HTTP/1.1 100 Continue\r\n\r\n";
    String head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    String chunks = "3;ext=1\r\nabc\r\n2\r\nde\r\n0\r\nTrailer: x\r\n\r\n";
    int port = serve(false, interim.concat(head).concat(chunks));
    HttpResponse response =
        open().send(HttpRequest.get(URI.create("http://127.0.0.1:" + port)), LIMITS);
    assertEquals("abcde", response.bodyText());
    assertTrue(requests.get(0).startsWith("GET / HTTP/1.1\r\n"));
    assertFalse(requests.get(0).contains("Content-Length"));
  }

  @Test
  void readsToEndOfStreamWithoutALength() throws Exception {
    int port = serve(false, "HTTP/1.0 200 OK\nX: y\n\nuntil close");
    assertEquals(
        "until close",
        open()
            .send(HttpRequest.get(URI.create("http://127.0.0.1:" + port + "/")), LIMITS)
            .bodyText());
  }

  @Test
  void noBodyForHeadAndNoContent() throws Exception {
    int port = serve(false, "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n");
    assertEquals(
        0,
        open()
            .send(HttpRequest.get(URI.create("http://127.0.0.1:" + port + "/")), LIMITS)
            .bodyLength());
    int head = serve(false, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n");
    assertEquals(
        0,
        open()
            .send(
                HttpRequest.builder("HEAD", URI.create("http://127.0.0.1:" + head + "/")).build(),
                LIMITS)
            .bodyLength());
  }

  @Test
  void returnsRedirectsUnfollowed() throws Exception {
    int port = serve(false, "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\n\r\n");
    HttpResponse response =
        open().send(HttpRequest.get(URI.create("http://127.0.0.1:" + port + "/")), LIMITS);
    assertEquals(302, response.status());
    assertEquals(1, requests.size());
  }

  @Test
  void stopsReadingPastTheLimit() throws Exception {
    String[] responses = {
      "HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\n",
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n0123456789abcdef\r\n1\r\nx\r\n0\r\n\r\n",
      "HTTP/1.1 200 OK\r\n\r\n0123456789abcdefg"
    };
    for (String raw : responses) {
      int port = serve(false, raw);
      HttpTransportException e =
          failure(open(), HttpRequest.get(URI.create("http://127.0.0.1:" + port + "/")), LIMITS);
      assertEquals(HttpTransportException.Kind.RESPONSE_TOO_LARGE, e.kind(), raw);
    }
    int exact = serve(false, "HTTP/1.1 200 OK\r\n\r\n0123456789abcdef");
    assertEquals(
        16,
        open()
            .send(HttpRequest.get(URI.create("http://127.0.0.1:" + exact + "/")), LIMITS)
            .bodyLength());
  }

  @Test
  void refusesMalformedResponses() throws Exception {
    String[] responses = {
      "HTTP/2 200 OK\r\n\r\n",
      "HTTP/1.1 20 OK\r\n\r\n",
      "HTTP/1.1 2x0 OK\r\n\r\n",
      "HTTP/1.1 600 Odd\r\n\r\n",
      "HTTP/1.1 2000\r\n\r\n",
      "HTTP/1.1 101 Switching\r\n\r\n",
      "HTTP/1.1 200 OK\r\nNo colon\r\n\r\n",
      "HTTP/1.1 200 OK\r\nBad Name: x\r\n\r\n",
      "HTTP/1.1 200 OK\r\nX: a\r\n folded\r\n\r\n",
      "HTTP/1.1 200 OK\r\nX: a\u0001b\r\n\r\n",
      "HTTP/1.1 200 OK\r\nContent-Length: 2, 3\r\n\r\nabc",
      "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
      "HTTP/1.1 200 OK\r\nContent-Length: \r\n\r\n",
      "HTTP/1.1 200 OK\r\nContent-Length: 1234567890123456789\r\n\r\n",
      "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab",
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nz\r\n",
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\r\n",
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n123456789\r\n",
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabc\r\n0\r\n\r\n",
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab",
      "HTTP/1.1 200 OK\r\n",
      ""
    };
    for (String raw : responses) {
      int port = serve(false, raw);
      HttpTransportException e =
          failure(
              open(),
              HttpRequest.get(URI.create("http://127.0.0.1:" + port + "/")),
              new HttpLimits(Duration.ofSeconds(5), 100));
      assertEquals(HttpTransportException.Kind.FAILED, e.kind(), raw);
    }
  }

  @Test
  void refusesAnOversizedHeader() throws Exception {
    int port =
        serve(
            false,
            "HTTP/1.1 200 OK\r\nX: "
                + "a".repeat(SocketHttpTransport.MAX_HEADER_BYTES)
                + "\r\n\r\n");
    assertEquals(
        HttpTransportException.Kind.FAILED,
        failure(open(), HttpRequest.get(URI.create("http://127.0.0.1:" + port + "/")), LIMITS)
            .kind());
  }

  @Test
  void timesOutASlowServer() throws Exception {
    int port = serve(false, "HTTP/1.1 200 OK\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1), 3000);
    long start = System.nanoTime();
    HttpTransportException e =
        failure(
            open(),
            HttpRequest.get(URI.create("http://127.0.0.1:" + port + "/")),
            new HttpLimits(Duration.ofMillis(200), 16));
    assertEquals(HttpTransportException.Kind.TIMEOUT, e.kind());
    assertTrue(System.nanoTime() - start < 2_000_000_000L);
  }

  @Test
  void refusesPrivateNetworksByDefault() throws Exception {
    int port = serve(false, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    SocketHttpTransport transport = SocketHttpTransport.create();
    for (String url :
        new String[] {
          "http://127.0.0.1:" + port + "/",
          "http://127.1.2.3:" + port + "/",
          "http://[::1]:" + port + "/",
          "http://localhost:" + port + "/",
          "http://api.localhost:" + port + "/"
        }) {
      HttpTransportException e = failure(transport, HttpRequest.get(URI.create(url)), LIMITS);
      assertEquals(HttpTransportException.Kind.REFUSED, e.kind(), url);
    }
    assertTrue(requests.isEmpty());
    // java.net.URI keeps no host for WHATWG-only forms such as 0x7f.1, so no request names one.
    assertThrows(
        IllegalArgumentException.class, () -> HttpRequest.get(URI.create("http://0x7f.1/")));
  }

  @Test
  void refusesANameWithAnyNonPublicAddressAndResolvesOnce() throws Exception {
    AtomicInteger lookups = new AtomicInteger();
    SocketHttpTransport transport =
        SocketHttpTransport.builder()
            .resolver(host -> {
              lookups.incrementAndGet();
              return List.of(
                  InetAddress.getByName("93.184.216.34"), InetAddress.getByName("10.0.0.1"));
            })
            .build();
    HttpTransportException e =
        failure(transport, HttpRequest.get(URI.create("https://as.test/")), LIMITS);
    assertEquals(HttpTransportException.Kind.REFUSED, e.kind());
    assertEquals("request refused: as.test resolves to a non-public address", e.getMessage());
    assertEquals(1, lookups.get());
  }

  @Test
  void dialsTheAddressItResolvedAndVerifiesTlsForTheName() throws Exception {
    int port = serve(true, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    List<String> lookups = new CopyOnWriteArrayList<>();
    SocketHttpTransport transport =
        SocketHttpTransport.builder()
            .allowPrivateNetwork(true)
            .sslContext(clientTls)
            .resolver(host -> {
              lookups.add(host);
              return List.of(InetAddress.getByName("127.0.0.2"), LOOPBACK);
            })
            .build();
    HttpResponse response =
        transport.send(HttpRequest.get(URI.create("https://AS.test:" + port + "/jwks")), LIMITS);
    assertEquals("ok", response.bodyText());
    assertEquals(List.of("as.test"), lookups);
    assertEquals(List.of("as.test"), serverNames);
    assertTrue(requests.get(0).contains("\r\nHost: AS.test:" + port + "\r\n"));
  }

  @Test
  void verifiesTlsForAnAddressLiteral() throws Exception {
    int port = serve(true, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    assertEquals(
        200,
        open()
            .send(HttpRequest.get(URI.create("https://127.0.0.1:" + port + "/")), LIMITS)
            .status());
    assertTrue(serverNames.isEmpty());
  }

  @Test
  void refusesACertificateForAnotherName() throws Exception {
    int port = serve(true, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    SocketHttpTransport transport =
        SocketHttpTransport.builder()
            .allowPrivateNetwork(true)
            .sslContext(clientTls)
            .resolver(host -> List.of(LOOPBACK))
            .build();
    HttpTransportException e =
        failure(transport, HttpRequest.get(URI.create("https://other.test:" + port + "/")), LIMITS);
    assertEquals(HttpTransportException.Kind.FAILED, e.kind());
    assertTrue(requests.isEmpty());
  }

  @Test
  void refusesAnUntrustedCertificate() throws Exception {
    int port = serve(true, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    SocketHttpTransport transport = SocketHttpTransport.builder().allowPrivateNetwork(true).build();
    assertEquals(
        HttpTransportException.Kind.FAILED,
        failure(transport, HttpRequest.get(URI.create("https://127.0.0.1:" + port + "/")), LIMITS)
            .kind());
  }

  @Test
  void reportsResolutionAndConnectionFailures() throws Exception {
    SocketHttpTransport failing =
        SocketHttpTransport.builder()
            .resolver(host -> {
              throw new java.net.UnknownHostException(host);
            })
            .build();
    HttpTransportException e =
        failure(failing, HttpRequest.get(URI.create("https://as.test/")), LIMITS);
    assertEquals(HttpTransportException.Kind.FAILED, e.kind());
    assertEquals("could not resolve as.test", e.getMessage());
    SocketHttpTransport empty = SocketHttpTransport.builder().resolver(host -> List.of()).build();
    assertEquals(
        HttpTransportException.Kind.FAILED,
        failure(empty, HttpRequest.get(URI.create("https://as.test/")), LIMITS).kind());
    int port;
    try (ServerSocket closed = new ServerSocket(0, 1, LOOPBACK)) {
      port = closed.getLocalPort();
    }
    assertEquals(
        HttpTransportException.Kind.FAILED,
        failure(open(), HttpRequest.get(URI.create("http://127.0.0.1:" + port + "/")), LIMITS)
            .kind());
  }

  @Test
  void refusesTransportHeaders() {
    HttpRequest request =
        HttpRequest.builder("GET", URI.create("https://example.com/"))
            .header("Content-Length", "0")
            .build();
    assertEquals(
        HttpTransportException.Kind.REFUSED,
        failure(SocketHttpTransport.create(), request, LIMITS).kind());
  }

  @Test
  void interruptionCancels() throws Exception {
    int port = serve(false, "HTTP/1.1 200 OK\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1), 3000);
    Thread.currentThread().interrupt();
    assertThrows(
        InterruptedException.class,
        () -> open().send(HttpRequest.get(URI.create("http://127.0.0.1:" + port + "/")), LIMITS));
    assertFalse(Thread.currentThread().isInterrupted());
    SocketHttpTransport resolving =
        SocketHttpTransport.builder()
            .resolver(host -> {
              throw new InterruptedException();
            })
            .build();
    assertThrows(
        InterruptedException.class,
        () -> resolving.send(HttpRequest.get(URI.create("https://as.test/")), LIMITS));
  }

  @Test
  void printsItsPolicy() {
    assertEquals(
        "SocketHttpTransport[allowPrivateNetwork=false]", SocketHttpTransport.create().toString());
  }
}
