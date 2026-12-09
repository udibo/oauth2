package com.udibo.oauth2.servlet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletResponse;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Request logging without query values. */
class RequestLogFilterTest {
  @Test
  void redactsEveryQueryValueAndKeepsNames() {
    assertEquals(
        "/auth/callback?code=[redacted]&state=[redacted]",
        RequestLogFilter.redactedRequestTarget(
            "https://app.example.com/auth/callback?code=secret&state=nonce#frag"));
    assertEquals("/", RequestLogFilter.redactedRequestTarget("https://app.example.com"));
    assertEquals(
        "/a%20b?x=[redacted]&x=[redacted]&flag=[redacted]",
        RequestLogFilter.redactedRequestTarget("https://h/a%20b?x=1&&x=2&flag"));
    assertEquals(
        "/?a%20b=[redacted]&c!'()*~=[redacted]&%C3%A9=[redacted]&%25zz=[redacted]&%EF%BF%BD=[redacted]",
        RequestLogFilter.redactedRequestTarget("https://h/?a+b=1&c!'()*~=2&%C3%A9=3&%zz=4&%ff=5"));
    assertEquals("/%20x", RequestLogFilter.redactedRequestTarget("http://h/ x#frag"));
    assertThrows(
        IllegalArgumentException.class,
        () -> RequestLogFilter.redactedRequestTarget("/relative?x=1"));
  }

  @Test
  void logsOneLinePerRequestWithItsStatus() throws Exception {
    List<String> lines = new ArrayList<>();
    RequestLogFilter filter = new RequestLogFilter(lines::add);
    OAuth2FilterTest.FakeRequest request = new OAuth2FilterTest.FakeRequest();
    request.url = "https://app.example/auth/callback";
    request.query = "code=secret";
    OAuth2FilterTest.FakeResponse response = new OAuth2FilterTest.FakeResponse();
    response.status = 302;
    filter.doFilter(request.proxy(), statusful(response), (req, res) -> {});
    assertEquals(1, lines.size());
    assertTrue(lines.get(0).matches("--> GET /auth/callback\\?code=\\[redacted\\] 302 \\d+ms"));
  }

  @Test
  void logsAThrowingChainAs500() {
    List<String> lines = new ArrayList<>();
    RequestLogFilter filter = new RequestLogFilter(lines::add);
    OAuth2FilterTest.FakeRequest request = new OAuth2FilterTest.FakeRequest();
    request.method = "POST";
    request.url = "https://app.example/token";
    assertThrows(
        ServletException.class,
        () ->
            filter.doFilter(
                request.proxy(),
                statusful(new OAuth2FilterTest.FakeResponse()),
                (req, res) -> {
                  throw new ServletException("boom");
                }));
    assertTrue(lines.get(0).startsWith("--> POST /token 500 "));
    new RequestLogFilter();
  }

  private static HttpServletResponse statusful(OAuth2FilterTest.FakeResponse response) {
    HttpServletResponse inner = response.proxy();
    return (HttpServletResponse)
        java.lang.reflect.Proxy.newProxyInstance(
            HttpServletResponse.class.getClassLoader(),
            new Class<?>[] {HttpServletResponse.class},
            (self, m, args) ->
                m.getName().equals("getStatus") ? response.status : m.invoke(inner, args));
  }
}
