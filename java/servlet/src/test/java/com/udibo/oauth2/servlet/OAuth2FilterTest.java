package com.udibo.oauth2.servlet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.OrganizationRequirement;
import com.udibo.oauth2.RequireConditions;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenReader;
import com.udibo.oauth2.User;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

/** The servlet filter in front of the resource server. */
class OAuth2FilterTest {
  record App(String id) implements Client {}

  record Member(String id) implements User {}

  private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");

  private final Map<String, Token<App, Member>> tokens = new HashMap<>();
  private final AtomicReference<@Nullable Exception> failure = new AtomicReference<>();
  private final TokenReader<App, Member> reader =
      access -> {
        Exception e = failure.get();
        if (e != null) {
          throw e;
        }
        return tokens.get(access);
      };

  OAuth2FilterTest() {
    tokens.put(
        "t1",
        Token.<App, Member>builder(Secret.of("t1"), new App("app"))
            .user(new Member("u1"))
            .scope(Scope.of("read"))
            .claims(Map.of("permissions", List.of("posts:read")))
            .accessTokenExpiresAt(NOW.plusSeconds(60))
            .build());
  }

  private ResourceServer<App, Member> server() {
    return ResourceServer.builder(reader)
        .clock(Clock.fixed(NOW, ZoneOffset.UTC))
        .requiredScope(Scope.of("read"))
        .build();
  }

  /** A request built on a dynamic proxy. */
  static final class FakeRequest {
    String method = "GET";
    String url = "https://api.example/posts";
    @Nullable String query;
    @Nullable String contentType;
    long contentLength = -1;
    final Map<String, List<String>> headers = new LinkedHashMap<>();
    final Map<String, String[]> parameters = new HashMap<>();
    final Map<String, Object> attributes = new HashMap<>();
    boolean parametersRead;
    @Nullable String pathInfo;
    String servletPath = "";
    byte[] body = new byte[0];

    FakeRequest type(String value) {
      contentType = value;
      return header("Content-Type", value);
    }

    FakeRequest header(String name, String value) {
      headers.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
      return this;
    }

    @SuppressWarnings("JdkObsolete") // getRequestURL returns a StringBuffer.
    HttpServletRequest proxy() {
      return (HttpServletRequest)
          Proxy.newProxyInstance(
              HttpServletRequest.class.getClassLoader(),
              new Class<?>[] {HttpServletRequest.class},
              (self, m, args) ->
                  switch (m.getName()) {
                    case "getMethod" -> method;
                    case "getRequestURL" -> new StringBuffer(url);
                    case "getQueryString" -> query;
                    case "getContentType" -> contentType;
                    case "getContentLengthLong" -> contentLength;
                    case "getHeaderNames" -> Collections.enumeration(headers.keySet());
                    case "getHeaders" ->
                        Collections.enumeration(headers.getOrDefault((String) args[0], List.of()));
                    case "getHeader" -> {
                      List<String> values = headers.get((String) args[0]);
                      yield values == null ? null : values.get(0);
                    }
                    case "getParameterValues" -> {
                      parametersRead = true;
                      yield parameters.get((String) args[0]);
                    }
                    case "getPathInfo" -> pathInfo;
                    case "getServletPath" -> servletPath;
                    case "getInputStream" -> input(body);
                    case "getAttribute" -> attributes.get((String) args[0]);
                    case "setAttribute" -> {
                      attributes.put((String) args[0], args[1]);
                      yield null;
                    }
                    case "toString" -> "FakeRequest";
                    default -> throw new UnsupportedOperationException(m.getName());
                  });
    }
  }

  static jakarta.servlet.ServletInputStream input(byte[] bytes) {
    java.io.ByteArrayInputStream in = new java.io.ByteArrayInputStream(bytes);
    return new jakarta.servlet.ServletInputStream() {
      @Override
      public boolean isFinished() {
        return in.available() == 0;
      }

      @Override
      public boolean isReady() {
        return true;
      }

      @Override
      public void setReadListener(jakarta.servlet.ReadListener listener) {}

      @Override
      public int read() {
        return in.read();
      }

      @Override
      public int read(byte[] b, int off, int len) {
        return in.read(b, off, len);
      }
    };
  }

  /** A recording response built on a dynamic proxy. */
  static final class FakeResponse {
    int status = 200;
    boolean committed;
    @Nullable String contentType;
    final Map<String, List<String>> headers =
        new java.util.TreeMap<>(String.CASE_INSENSITIVE_ORDER);
    final ByteArrayOutputStream body = new ByteArrayOutputStream();
    final ServletOutputStream out =
        new ServletOutputStream() {
          @Override
          public boolean isReady() {
            return true;
          }

          @Override
          public void setWriteListener(WriteListener listener) {}

          @Override
          public void write(int b) {
            body.write(b);
          }
        };

    String body() {
      return body.toString(StandardCharsets.UTF_8);
    }

    @Nullable String header(String name) {
      List<String> values = headers.get(name);
      return values == null ? null : values.get(0);
    }

    HttpServletResponse proxy() {
      return (HttpServletResponse)
          Proxy.newProxyInstance(
              HttpServletResponse.class.getClassLoader(),
              new Class<?>[] {HttpServletResponse.class},
              (self, m, args) ->
                  switch (m.getName()) {
                    case "isCommitted" -> committed;
                    case "resetBuffer" -> {
                      body.reset();
                      yield null;
                    }
                    case "setStatus" -> {
                      status = (Integer) args[0];
                      yield null;
                    }
                    case "setHeader" -> {
                      headers.put((String) args[0], new ArrayList<>(List.of((String) args[1])));
                      yield null;
                    }
                    case "addHeader" -> {
                      headers
                          .computeIfAbsent((String) args[0], k -> new ArrayList<>())
                          .add((String) args[1]);
                      yield null;
                    }
                    case "setContentType" -> {
                      contentType = (String) args[0];
                      yield null;
                    }
                    case "setContentLength" -> null;
                    case "getOutputStream" -> out;
                    case "toString" -> "FakeResponse";
                    default -> throw new UnsupportedOperationException(m.getName());
                  });
    }
  }

  private static final class Chain implements FilterChain {
    @Nullable ServletRequest request;

    @Override
    public void doFilter(ServletRequest request, ServletResponse response) {
      this.request = request;
    }
  }

  @Test
  void admitsAValidTokenAndExposesIt() throws Exception {
    OAuth2Filter<App, Member> filter = OAuth2Filter.builder(server()).build();
    FakeRequest request = new FakeRequest().header("Authorization", "Bearer t1");
    request.query = "page=2";
    FakeResponse response = new FakeResponse();
    Chain chain = new Chain();
    filter.doFilter(request.proxy(), response.proxy(), chain);
    ServletRequest passed = chain.request;
    assertTrue(passed != null);
    Token<App, Member> token = OAuth2Filter.token(passed);
    assertEquals("app", token.client().id());
    assertTrue(OAuth2Filter.authorization(passed).can("posts:read"));
    assertEquals(200, response.status);
    assertTrue(filter.toString().startsWith("OAuth2Filter["));
  }

  @Test
  void writesRefusalsWithTheirChallenge() throws Exception {
    OAuth2Filter<App, Member> filter = OAuth2Filter.builder(server()).build();
    FakeResponse response = new FakeResponse();
    Chain chain = new Chain();
    filter.doFilter(new FakeRequest().proxy(), response.proxy(), chain);
    assertNull(chain.request);
    assertEquals(401, response.status);
    assertEquals("Bearer realm=\"Service\"", response.header("WWW-Authenticate"));
    assertEquals(OAuth2Exception.OAUTH2_MEDIA_TYPE, response.contentType);
    assertTrue(response.body().contains("\"error\":\"access_denied\""));

    FakeResponse invalid = new FakeResponse();
    filter.doFilter(
        new FakeRequest().header("Authorization", "Bearer nope").proxy(), invalid.proxy(), chain);
    assertEquals(401, invalid.status);
    assertTrue(invalid.header("WWW-Authenticate").contains("error=\"invalid_token\""));

    FakeResponse committed = new FakeResponse();
    committed.committed = true;
    assertThrows(
        IllegalStateException.class,
        () -> filter.doFilter(new FakeRequest().proxy(), committed.proxy(), chain));
  }

  @Test
  void refusesAHostNameThatEndsInADot() throws Exception {
    OAuth2Filter<App, Member> filter = OAuth2Filter.builder(server()).build();
    for (String host : List.of("api.example.", "api.example.:8443", "api.example%2E")) {
      FakeRequest request = new FakeRequest().header("Authorization", "Bearer t1");
      request.url = "https://" + host + "/posts";
      FakeResponse response = new FakeResponse();
      Chain chain = new Chain();
      filter.doFilter(request.proxy(), response.proxy(), chain);
      assertNull(chain.request);
      assertEquals(400, response.status);
      assertTrue(response.body().contains("\"error\":\"invalid_request\""));
    }
    for (String host : List.of("api.example", "api.example:8443", "127.0.0.1:80", "[::1]:80")) {
      FakeRequest request = new FakeRequest().header("Authorization", "Bearer t1");
      request.url = "https://" + host + "/posts";
      Chain chain = new Chain();
      filter.doFilter(request.proxy(), new FakeResponse().proxy(), chain);
      assertTrue(chain.request != null, host);
    }
  }

  @Test
  void enforcesConditions() throws Exception {
    OAuth2Filter<App, Member> filter =
        OAuth2Filter.builder(server())
            .require(RequireConditions.builder().permission("posts:write").build())
            .build();
    FakeResponse response = new FakeResponse();
    Chain chain = new Chain();
    filter.doFilter(
        new FakeRequest().header("Authorization", "Bearer t1").proxy(), response.proxy(), chain);
    assertNull(chain.request);
    assertEquals(403, response.status);
    assertNull(response.header("WWW-Authenticate"));
    assertTrue(response.body().contains("insufficient_permissions"));

    OAuth2Filter<App, Member> org =
        OAuth2Filter.builder(server())
            .require(
                RequireConditions.builder().organization(OrganizationRequirement.any()).build())
            .errorFormat(ErrorFormat.PROBLEM_DETAILS)
            .build();
    FakeResponse problem = new FakeResponse();
    org.doFilter(
        new FakeRequest().header("Authorization", "Bearer t1").proxy(), problem.proxy(), chain);
    assertEquals(403, problem.status);
    assertTrue(problem.body().contains("\"status\":403"), problem.body());
  }

  @Test
  void readsFormBodyTokensOnlyWhenEnabled() throws Exception {
    FakeRequest form = new FakeRequest();
    form.method = "POST";
    form.type("application/x-www-form-urlencoded; charset=UTF-8");
    form.contentLength = 15;
    form.parameters.put("access_token", new String[] {"t1"});

    FakeResponse off = new FakeResponse();
    Chain chain = new Chain();
    OAuth2Filter.builder(server()).build().doFilter(form.proxy(), off.proxy(), chain);
    assertEquals(401, off.status);
    assertFalse(form.parametersRead);

    OAuth2Filter<App, Member> on = OAuth2Filter.builder(server()).formBodyTokens(true).build();
    FakeResponse admitted = new FakeResponse();
    on.doFilter(form.proxy(), admitted.proxy(), chain);
    assertEquals(200, admitted.status);
    assertTrue(chain.request != null);

    form.parameters.put("access_token", new String[] {"t1", "t1"});
    FakeResponse twice = new FakeResponse();
    chain.request = null;
    on.doFilter(form.proxy(), twice.proxy(), chain);
    assertEquals(401, twice.status);

    form.contentLength = server().maxTokenBodyBytes() + 1L;
    form.parameters.put("access_token", new String[] {"t1"});
    form.parametersRead = false;
    FakeResponse large = new FakeResponse();
    on.doFilter(form.proxy(), large.proxy(), chain);
    assertEquals(401, large.status);
    assertFalse(form.parametersRead);

    for (FakeRequest skipped : skippedForms()) {
      FakeResponse r = new FakeResponse();
      on.doFilter(skipped.proxy(), r.proxy(), chain);
      assertFalse(skipped.parametersRead);
    }
    FakeRequest missing = new FakeRequest();
    missing.method = "POST";
    missing.type("application/x-www-form-urlencoded");
    missing.contentLength = 3;
    FakeResponse none = new FakeResponse();
    on.doFilter(missing.proxy(), none.proxy(), chain);
    assertEquals(401, none.status);
  }

  private static List<FakeRequest> skippedForms() {
    List<FakeRequest> forms = new ArrayList<>();
    FakeRequest get = new FakeRequest();
    get.type("application/x-www-form-urlencoded");
    get.contentLength = 5;
    forms.add(get);
    FakeRequest json = new FakeRequest();
    json.method = "POST";
    json.type("application/json");
    json.contentLength = 5;
    forms.add(json);
    FakeRequest untyped = new FakeRequest();
    untyped.method = "POST";
    untyped.contentLength = 5;
    forms.add(untyped);
    FakeRequest empty = new FakeRequest();
    empty.method = "POST";
    empty.type("application/x-www-form-urlencoded");
    empty.contentLength = 0;
    forms.add(empty);
    FakeRequest header = new FakeRequest().header("Authorization", "Basic x");
    header.method = "POST";
    header.type("application/x-www-form-urlencoded");
    header.contentLength = 5;
    forms.add(header);
    return forms;
  }

  @Test
  void readerFailuresPropagateAndOutagesAreWritten() throws Exception {
    OAuth2Filter<App, Member> filter = OAuth2Filter.builder(server()).build();
    HttpServletRequest request = new FakeRequest().header("Authorization", "Bearer t1").proxy();
    Chain chain = new Chain();

    failure.set(new IllegalStateException("jwks down"));
    ServletException e =
        assertThrows(
            ServletException.class,
            () -> filter.doFilter(request, new FakeResponse().proxy(), chain));
    assertInstanceOf(IllegalStateException.class, e.getCause());

    failure.set(OAuth2Exception.of(ErrorCode.Standard.TEMPORARILY_UNAVAILABLE, "later"));
    FakeResponse outage = new FakeResponse();
    filter.doFilter(request, outage.proxy(), chain);
    assertEquals(503, outage.status);

    failure.set(new InterruptedException());
    assertThrows(
        ServletException.class, () -> filter.doFilter(request, new FakeResponse().proxy(), chain));
    assertTrue(Thread.interrupted());
    assertNull(chain.request);
  }

  @Test
  void refusesMalformedUrlsAndNonHttpExchanges() throws Exception {
    OAuth2Filter<App, Member> filter = OAuth2Filter.builder(server()).build();
    FakeRequest bad = new FakeRequest().header("Authorization", "Bearer t1");
    bad.url = "https://api.example/a b";
    FakeResponse response = new FakeResponse();
    filter.doFilter(bad.proxy(), response.proxy(), new Chain());
    assertEquals(400, response.status);

    ServletRequest plain =
        (ServletRequest)
            Proxy.newProxyInstance(
                ServletRequest.class.getClassLoader(),
                new Class<?>[] {ServletRequest.class},
                (self, m, args) -> null);
    assertThrows(
        ServletException.class,
        () -> filter.doFilter(plain, new FakeResponse().proxy(), new Chain()));
    ServletResponse plainResponse =
        (ServletResponse)
            Proxy.newProxyInstance(
                ServletResponse.class.getClassLoader(),
                new Class<?>[] {ServletResponse.class},
                (self, m, args) -> null);
    assertThrows(
        ServletException.class,
        () -> filter.doFilter(new FakeRequest().proxy(), plainResponse, new Chain()));
  }

  @Test
  void accessorsRefuseAnUnauthenticatedRequest() {
    HttpServletRequest request = new FakeRequest().proxy();
    assertThrows(IllegalStateException.class, () -> OAuth2Filter.token(request));
    assertThrows(IllegalStateException.class, () -> OAuth2Filter.authorization(request));
    assertSame(ErrorFormat.OAUTH2, ErrorFormat.valueOf("OAUTH2"));
  }
}
