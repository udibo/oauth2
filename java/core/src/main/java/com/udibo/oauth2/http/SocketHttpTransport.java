package com.udibo.oauth2.http;

import com.udibo.oauth2.internal.Hosts;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.jspecify.annotations.Nullable;

/**
 * The built-in {@link HttpTransport}: HTTP/1.1 over a socket the transport dials itself, so it can
 * refuse private networks for certain.
 *
 * <p>By default it refuses private networks ({@link PrivateNetwork}): a host written as a private
 * address, {@code localhost} or a name under {@code .localhost} is refused before anything is sent,
 * and a name is resolved once and refused when any address it resolves to is not public. The
 * transport then connects only to the addresses it checked, so a name whose answer changes between
 * the check and the connect cannot reach a private address. {@link
 * Builder#allowPrivateNetwork(boolean)} turns the rule off, for development or for an authorization
 * server reached on a private network.
 *
 * <p>Each request opens one connection and closes it ({@code Connection: close}); TLS verifies the
 * server's certificate against the URL's host and sends it as SNI. It never follows a redirect,
 * applies {@link HttpLimits#timeout()} to the connect, the handshake and every read, and stops
 * reading at {@link HttpLimits#maxResponseBytes()}. It does not use a proxy; an application that
 * needs one, or HTTP/2, uses {@link JdkHttpTransport} and owns its network policy.
 *
 * <p>On a virtual thread, interruption stops a blocked read at once; on a platform thread the
 * transport notices it between steps or at the deadline. Either way it throws {@link
 * InterruptedException}.
 */
public final class SocketHttpTransport implements HttpTransport {
  /** The largest status line, header block or trailer block read, in bytes. */
  public static final int MAX_HEADER_BYTES = 65536;

  /** Resolves a host name to the addresses it may be reached at. */
  @FunctionalInterface
  public interface Resolver {
    /**
     * The addresses of a name.
     *
     * @param host a host name, lower case, never an IP literal
     * @return the addresses, in the order to try them
     * @throws Exception when the name cannot be resolved
     */
    List<InetAddress> resolve(String host) throws Exception;
  }

  private final boolean allowPrivateNetwork;
  private final Resolver resolver;
  private final @Nullable SSLContext sslContext;

  private SocketHttpTransport(Builder builder) {
    this.allowPrivateNetwork = builder.allowPrivateNetwork;
    this.resolver = builder.resolver;
    this.sslContext = builder.sslContext;
  }

  /**
   * A transport that refuses private networks, resolves with the JVM's resolver and verifies TLS
   * with the default {@code SSLContext}.
   *
   * @return the transport
   */
  public static SocketHttpTransport create() {
    return builder().build();
  }

  /**
   * A builder, starting from the defaults of {@link #create()}.
   *
   * @return the builder
   */
  public static Builder builder() {
    return new Builder();
  }

  /** Configures a {@link SocketHttpTransport}. */
  public static final class Builder {
    private boolean allowPrivateNetwork;
    private Resolver resolver = host -> List.of(InetAddress.getAllByName(host));
    private @Nullable SSLContext sslContext;

    private Builder() {}

    /**
     * Whether requests may reach loopback, private and other non-public addresses. Off by default.
     *
     * @param allow {@code true} to allow them
     * @return this builder
     */
    public Builder allowPrivateNetwork(boolean allow) {
      this.allowPrivateNetwork = allow;
      return this;
    }

    /**
     * The resolver for host names. The transport checks and dials exactly the addresses it returns.
     *
     * @param resolver the resolver
     * @return this builder
     */
    public Builder resolver(Resolver resolver) {
      this.resolver = resolver;
      return this;
    }

    /**
     * The TLS context for {@code https} requests, for a custom trust store or a client certificate.
     * The default is {@code SSLContext.getDefault()}.
     *
     * @param sslContext the context
     * @return this builder
     */
    public Builder sslContext(SSLContext sslContext) {
      this.sslContext = sslContext;
      return this;
    }

    /**
     * The transport.
     *
     * @return the transport
     */
    public SocketHttpTransport build() {
      return new SocketHttpTransport(this);
    }
  }

  @Override
  public HttpResponse send(HttpRequest request, HttpLimits limits)
      throws HttpTransportException, InterruptedException {
    HttpTransport.checkTransportHeaders(request);
    long deadline = System.nanoTime() + limits.timeout().toNanos();
    URI uri = request.uri();
    boolean https = uri.getScheme().equalsIgnoreCase("https");
    String rawHost = uri.getHost();
    int port = uri.getPort() >= 0 ? uri.getPort() : https ? 443 : 80;
    String tlsHost;
    boolean sni;
    List<InetAddress> addresses;
    switch (Hosts.parse(rawHost == null ? "" : rawHost)) {
      case Hosts.Literal literal -> {
        if (!allowPrivateNetwork && !PrivateNetwork.isPublic(literal.address())) {
          throw refused("the request names a non-public address");
        }
        tlsHost = literal.address().getHostAddress();
        sni = false;
        addresses = List.of(literal.address());
      }
      case Hosts.Name name -> {
        String host = name.name();
        if (!allowPrivateNetwork && (host.equals("localhost") || host.endsWith(".localhost"))) {
          throw refused("the request names localhost");
        }
        addresses = resolve(host);
        if (!allowPrivateNetwork) {
          for (InetAddress address : addresses) {
            if (!PrivateNetwork.isPublic(address)) {
              throw refused(host + " resolves to a non-public address");
            }
          }
        }
        tlsHost = host;
        sni = true;
      }
      case Hosts.Invalid invalid -> throw refused("the request's host is not valid");
    }
    Socket socket = connect(addresses, port, deadline);
    try {
      if (https) {
        socket = handshake(socket, tlsHost, sni, port, deadline);
      }
      write(socket.getOutputStream(), request);
      InputStream in = new DeadlineInputStream(socket, deadline);
      return read(in, request.method().equals("HEAD"), limits.maxResponseBytes());
    } catch (SocketTimeoutException e) {
      checkInterrupted();
      throw new HttpTransportException(HttpTransportException.Kind.TIMEOUT, "request timed out", e);
    } catch (IOException e) {
      checkInterrupted();
      throw new HttpTransportException(
          HttpTransportException.Kind.FAILED, "request failed: " + e.getMessage(), e);
    } finally {
      try {
        socket.close();
      } catch (IOException e) {
        // Nothing more to read.
      }
    }
  }

  private List<InetAddress> resolve(String host)
      throws HttpTransportException, InterruptedException {
    List<InetAddress> addresses;
    try {
      addresses = resolver.resolve(host);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      throw new HttpTransportException(
          HttpTransportException.Kind.FAILED, "could not resolve " + host, e);
    }
    if (addresses.isEmpty()) {
      throw new HttpTransportException(
          HttpTransportException.Kind.FAILED, host + " resolves to no address");
    }
    return List.copyOf(addresses);
  }

  static Socket connect(List<InetAddress> addresses, int port, long deadline)
      throws HttpTransportException, InterruptedException {
    IOException last = null;
    for (InetAddress address : addresses) {
      checkInterrupted();
      int remaining = remainingMillis(deadline);
      if (remaining <= 0) {
        break;
      }
      Socket socket = new Socket();
      try {
        socket.setTcpNoDelay(true);
        socket.connect(new InetSocketAddress(address, port), remaining);
        return socket;
      } catch (IOException e) {
        last = e;
        try {
          socket.close();
        } catch (IOException ignored) {
          // The connect failed; nothing is open.
        }
      }
    }
    checkInterrupted();
    if (remainingMillis(deadline) <= 0 || last instanceof SocketTimeoutException) {
      throw new HttpTransportException(
          HttpTransportException.Kind.TIMEOUT, "request timed out", last);
    }
    throw new HttpTransportException(HttpTransportException.Kind.FAILED, "could not connect", last);
  }

  private Socket handshake(Socket socket, String host, boolean sni, int port, long deadline)
      throws IOException, HttpTransportException {
    SSLContext context;
    try {
      context = sslContext != null ? sslContext : SSLContext.getDefault();
    } catch (NoSuchAlgorithmException e) {
      throw new HttpTransportException(
          HttpTransportException.Kind.FAILED, "no TLS context is available", e);
    }
    SSLSocket ssl = (SSLSocket) context.getSocketFactory().createSocket(socket, host, port, true);
    SSLParameters parameters = ssl.getSSLParameters();
    parameters.setEndpointIdentificationAlgorithm("HTTPS");
    if (sni) {
      parameters.setServerNames(List.of(new SNIHostName(host)));
    }
    ssl.setSSLParameters(parameters);
    int remaining = remainingMillis(deadline);
    if (remaining <= 0) {
      throw new SocketTimeoutException("deadline passed");
    }
    ssl.setSoTimeout(remaining);
    ssl.startHandshake();
    return ssl;
  }

  private static void write(OutputStream out, HttpRequest request) throws IOException {
    URI uri = request.uri();
    String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
    String target = uri.getRawQuery() == null ? path : path + "?" + uri.getRawQuery();
    StringBuilder head = new StringBuilder();
    head.append(request.method()).append(' ').append(target).append(" HTTP/1.1\r\n");
    head.append("Host: ").append(uri.getRawAuthority()).append("\r\n");
    for (HttpHeaders.Field field : request.headers().fields()) {
      head.append(field.name()).append(": ").append(field.value()).append("\r\n");
    }
    String method = request.method();
    if (request.bodyLength() > 0
        || method.equals("POST")
        || method.equals("PUT")
        || method.equals("PATCH")) {
      head.append("Content-Length: ").append(request.bodyLength()).append("\r\n");
    }
    head.append("Connection: close\r\n\r\n");
    byte[] headBytes = head.toString().getBytes(StandardCharsets.ISO_8859_1);
    byte[] body = request.body();
    byte[] message = new byte[headBytes.length + body.length];
    System.arraycopy(headBytes, 0, message, 0, headBytes.length);
    System.arraycopy(body, 0, message, headBytes.length, body.length);
    out.write(message);
    out.flush();
  }

  private static HttpResponse read(InputStream in, boolean head, int maxBytes)
      throws IOException, HttpTransportException {
    int[] budget = {MAX_HEADER_BYTES};
    int status;
    HttpHeaders headers;
    while (true) {
      String statusLine = line(in, budget);
      status = statusCode(statusLine);
      headers = fields(in, budget);
      if (status >= 200) {
        break;
      }
      if (status == 101) {
        throw new IOException("unexpected protocol switch");
      }
      budget[0] = MAX_HEADER_BYTES;
    }
    byte[] body;
    if (head || status == 204 || status == 304) {
      body = new byte[0];
    } else if (headers.contains("transfer-encoding")) {
      List<String> codings = headers.all("transfer-encoding");
      String lastCoding = codings.get(codings.size() - 1);
      int comma = lastCoding.lastIndexOf(',');
      String coding = (comma < 0 ? lastCoding : lastCoding.substring(comma + 1)).trim();
      if (!coding.equalsIgnoreCase("chunked") || codings.size() > 1 || comma >= 0) {
        throw new IOException("unsupported transfer coding");
      }
      body = chunked(in, maxBytes);
    } else if (headers.contains("content-length")) {
      long length = contentLength(headers.all("content-length"));
      if (length > maxBytes) {
        throw tooLarge(maxBytes);
      }
      body = in.readNBytes((int) length);
      if (body.length != length) {
        throw new IOException("response body ended early");
      }
    } else {
      body = in.readNBytes(maxBytes);
      if (in.read() >= 0) {
        throw tooLarge(maxBytes);
      }
    }
    return HttpResponse.of(status, headers, body);
  }

  private static int statusCode(String line) throws IOException {
    if (!(line.startsWith("HTTP/1.1 ") || line.startsWith("HTTP/1.0 "))
        || line.length() < 12
        || (line.length() > 12 && line.charAt(12) != ' ')) {
      throw new IOException("malformed status line");
    }
    int status = 0;
    for (int i = 9; i < 12; i++) {
      char c = line.charAt(i);
      if (c < '0' || c > '9') {
        throw new IOException("malformed status line");
      }
      status = status * 10 + (c - '0');
    }
    if (status < 100 || status > 599) {
      throw new IOException("malformed status line");
    }
    return status;
  }

  private static HttpHeaders fields(InputStream in, int[] budget) throws IOException {
    HttpHeaders.Builder builder = HttpHeaders.builder();
    while (true) {
      String line = line(in, budget);
      if (line.isEmpty()) {
        return builder.build();
      }
      int colon = line.indexOf(':');
      if (colon <= 0) {
        throw new IOException("malformed header field");
      }
      try {
        builder.add(line.substring(0, colon), line.substring(colon + 1).strip());
      } catch (IllegalArgumentException e) {
        throw new IOException("malformed header field", e);
      }
    }
  }

  private static long contentLength(List<String> values) throws IOException {
    long length = -1;
    for (String value : values) {
      for (String part : value.split(",", -1)) {
        String digits = part.strip();
        if (digits.isEmpty() || digits.length() > 18) {
          throw new IOException("malformed Content-Length");
        }
        long n = 0;
        for (int i = 0; i < digits.length(); i++) {
          char c = digits.charAt(i);
          if (c < '0' || c > '9') {
            throw new IOException("malformed Content-Length");
          }
          n = n * 10 + (c - '0');
        }
        if (length >= 0 && n != length) {
          throw new IOException("conflicting Content-Length");
        }
        length = n;
      }
    }
    return length;
  }

  private static byte[] chunked(InputStream in, int maxBytes)
      throws IOException, HttpTransportException {
    ByteArrayOutputStream body = new ByteArrayOutputStream();
    int[] budget = {MAX_HEADER_BYTES};
    while (true) {
      String sizeLine = line(in, budget);
      int semicolon = sizeLine.indexOf(';');
      String hex = (semicolon < 0 ? sizeLine : sizeLine.substring(0, semicolon)).strip();
      if (hex.isEmpty() || hex.length() > 8) {
        throw new IOException("malformed chunk size");
      }
      long size = 0;
      for (int i = 0; i < hex.length(); i++) {
        int digit = Character.digit(hex.charAt(i), 16);
        if (digit < 0 || hex.charAt(i) >= 0x80) {
          throw new IOException("malformed chunk size");
        }
        size = size * 16 + digit;
      }
      if (size == 0) {
        fields(in, budget);
        return body.toByteArray();
      }
      if (body.size() + size > maxBytes) {
        throw tooLarge(maxBytes);
      }
      byte[] chunk = in.readNBytes((int) size);
      if (chunk.length != size) {
        throw new IOException("response body ended early");
      }
      body.write(chunk);
      if (!line(in, budget).isEmpty()) {
        throw new IOException("malformed chunk");
      }
    }
  }

  /** One line ending in CRLF or LF, without the ending, read as Latin-1 within the budget. */
  private static String line(InputStream in, int[] budget) throws IOException {
    StringBuilder line = new StringBuilder();
    while (true) {
      int b = in.read();
      if (b < 0) {
        throw new IOException("connection closed mid-response");
      }
      if (--budget[0] < 0) {
        throw new IOException("response header too large");
      }
      if (b == '\n') {
        int end = line.length();
        if (end > 0 && line.charAt(end - 1) == '\r') {
          line.setLength(end - 1);
        }
        return line.toString();
      }
      line.append((char) b);
    }
  }

  private static HttpTransportException tooLarge(int maxBytes) {
    return new HttpTransportException(
        HttpTransportException.Kind.RESPONSE_TOO_LARGE, "response exceeded " + maxBytes + " bytes");
  }

  private static HttpTransportException refused(String reason) {
    return new HttpTransportException(
        HttpTransportException.Kind.REFUSED, "request refused: " + reason);
  }

  private static void checkInterrupted() throws InterruptedException {
    if (Thread.interrupted()) {
      throw new InterruptedException("request cancelled");
    }
  }

  private static int remainingMillis(long deadline) {
    long nanos = deadline - System.nanoTime();
    if (nanos <= 0) {
      return 0;
    }
    return (int) Math.min(Integer.MAX_VALUE, Math.max(1, TimeUnit.NANOSECONDS.toMillis(nanos)));
  }

  /** Sets the socket's read timeout to what is left before each read, so the deadline holds. */
  private static final class DeadlineInputStream extends InputStream {
    private final Socket socket;
    private final InputStream in;
    private final long deadline;

    DeadlineInputStream(Socket socket, long deadline) throws IOException {
      this.socket = socket;
      this.in = new java.io.BufferedInputStream(socket.getInputStream());
      this.deadline = deadline;
    }

    private void arm() throws IOException {
      if (Thread.currentThread().isInterrupted()) {
        throw new IOException("interrupted");
      }
      int remaining = remainingMillis(deadline);
      if (remaining <= 0) {
        throw new SocketTimeoutException("deadline passed");
      }
      socket.setSoTimeout(remaining);
    }

    @Override
    public int read() throws IOException {
      arm();
      return in.read();
    }

    @Override
    public int read(byte[] buffer, int offset, int length) throws IOException {
      arm();
      return in.read(buffer, offset, length);
    }
  }

  @Override
  public String toString() {
    return "SocketHttpTransport[allowPrivateNetwork=" + allowPrivateNetwork + "]";
  }
}
