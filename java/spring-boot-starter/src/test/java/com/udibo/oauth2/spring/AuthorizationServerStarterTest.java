package com.udibo.oauth2.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.AuthorizationServerContext;
import com.udibo.oauth2.BasicAuth;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientCredentialsGrant;
import com.udibo.oauth2.ConsentDecision;
import com.udibo.oauth2.ConsentHandler;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.GrantServices;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenPolicy;
import com.udibo.oauth2.User;
import com.udibo.oauth2.UserAuthentication;
import com.udibo.oauth2.UserAuthenticator;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.servlet.AuthorizationServerServlet;
import com.udibo.oauth2.testing.MemoryAuthorizationCodeService;
import com.udibo.oauth2.testing.MemoryClientService;
import com.udibo.oauth2.testing.MemoryTokenStore;
import com.udibo.oauth2.testing.MemoryUserService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.util.TestPropertyValues;
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;

/** The starter serving an application's authorization server. */
class AuthorizationServerStarterTest {
  record App(String id, Set<GrantType> grants) implements Client {}

  record Person(String id) implements User {}

  record Services(
      MemoryClientService<App, Person> clientService,
      MemoryTokenStore<App, Person> tokenService,
      TokenPolicy<App, Person> tokenPolicy,
      TokenGenerator<App, Person> tokenGenerator)
      implements GrantServices<App, Person> {}

  /** An application with a server but no user authenticator. */
  @Configuration(proxyBeanMethods = false)
  static class ServerOnly {
    @Bean
    AuthorizationServer<App, Person, Services> authorizationServer() {
      MemoryClientService<App, Person> clients =
          MemoryClientService.create(MemoryUserService.create());
      clients.register(
          new App("svc", Set.of(GrantType.Standard.CLIENT_CREDENTIALS)), Secret.of("s3cret"), null);
      Clock clock = Clock.systemUTC();
      Services services =
          new Services(
              clients,
              MemoryTokenStore.create(MemoryAuthorizationCodeService.create(), clock),
              DefaultTokenPolicy.<App, Person>builder().clock(clock).build(),
              TokenGenerator.opaque());
      return AuthorizationServer.<App, Person, Services>builder(
              AuthorizationServerContext.builder(services).issuer("https://as.example").build())
          .grant(ClientCredentialsGrant.<App, Person>builder().build())
          .build();
    }
  }

  /** The server plus a user authenticator and consent handler. */
  @Configuration(proxyBeanMethods = false)
  static class Complete extends ServerOnly {
    @Bean
    UserAuthenticator<App, Person> userAuthenticator() {
      return (request, authentication) ->
          new UserAuthentication.Reply<>(HttpResponse.of(401, HttpHeaders.EMPTY, "sign in"));
    }

    @Bean
    ConsentHandler<App, Person> consentHandler() {
      return (client, scope, user, authentication) -> new ConsentDecision.Approved(null);
    }
  }

  /** The complete application with a resource server, so the default token chain is on too. */
  @Configuration(proxyBeanMethods = false)
  static class WithResourceServer extends Complete {
    @Bean
    ResourceServer<App, Person> resourceServer() {
      return ResourceServer.<App, Person>builder(access -> null).build();
    }
  }

  private static AnnotationConfigWebApplicationContext start(Class<?> app, String... properties) {
    AnnotationConfigWebApplicationContext context = new AnnotationConfigWebApplicationContext();
    context.setServletContext(new MockServletContext());
    context.register(
        app,
        UdiboResourceServerAutoConfiguration.class,
        UdiboResourceServerSecurityAutoConfiguration.class,
        UdiboAuthorizationServerAutoConfiguration.class);
    TestPropertyValues.of(properties).applyTo(context);
    context.refresh();
    return context;
  }

  @SuppressWarnings("unchecked")
  private static ServletRegistrationBean<AuthorizationServerServlet<?, ?, ?>> registration(
      AnnotationConfigWebApplicationContext context) {
    return context.getBean("udiboAuthorizationServerServlet", ServletRegistrationBean.class);
  }

  private static MockHttpServletRequest tokenRequest(String servletPath, String pathInfo) {
    MockHttpServletRequest request =
        new MockHttpServletRequest("POST", servletPath + (pathInfo == null ? "" : pathInfo));
    request.setServletPath(servletPath);
    request.setPathInfo(pathInfo);
    request.setContentType("application/x-www-form-urlencoded");
    request.addHeader("Authorization", BasicAuth.encode("svc", "s3cret"));
    request.setContent(
        "grant_type=client_credentials".getBytes(java.nio.charset.StandardCharsets.UTF_8));
    return request;
  }

  @Test
  void servesTheEndpointsAtTheirDefaultPaths() throws Exception {
    try (AnnotationConfigWebApplicationContext context = start(Complete.class)) {
      ServletRegistrationBean<AuthorizationServerServlet<?, ?, ?>> registration =
          registration(context);
      Collection<String> mappings = registration.getUrlMappings();
      assertTrue(mappings.contains("/token"));
      assertTrue(mappings.contains("/.well-known/openid-configuration"));
      MockHttpServletResponse response = new MockHttpServletResponse();
      registration.getServlet().service(tokenRequest("/token", null), response);
      assertEquals(200, response.getStatus(), response.getContentAsString());
      assertTrue(response.getContentAsString().contains("access_token"));
    }
  }

  @Test
  void servesTheEndpointsBelowAPath() throws Exception {
    try (AnnotationConfigWebApplicationContext context =
        start(Complete.class, "udibo.oauth2.authorization-server.path=/oauth2")) {
      ServletRegistrationBean<AuthorizationServerServlet<?, ?, ?>> registration =
          registration(context);
      assertEquals(List.of("/oauth2/*"), new ArrayList<>(registration.getUrlMappings()));
      MockHttpServletResponse response = new MockHttpServletResponse();
      registration.getServlet().service(tokenRequest("/oauth2", "/token"), response);
      assertEquals(200, response.getStatus(), response.getContentAsString());
    }
  }

  @Test
  void needsAUserAuthenticator() {
    try (AnnotationConfigWebApplicationContext context = start(ServerOnly.class)) {
      assertFalse(context.containsBean("udiboAuthorizationServerServlet"));
    }
  }

  @Test
  void refusesAMalformedPath() {
    UdiboAuthorizationServerProperties properties = new UdiboAuthorizationServerProperties();
    assertThrows(IllegalArgumentException.class, () -> properties.setPath("oauth2"));
    assertThrows(IllegalArgumentException.class, () -> properties.setPath("/oauth2/"));
  }

  /** Records whether the chain reached the application. */
  private static final class Recorder implements FilterChain {
    boolean called;

    @Override
    public void doFilter(ServletRequest request, ServletResponse response) {
      called = true;
    }
  }

  @Test
  void letsTheEndpointsThroughSpringSecurityWhileOtherPathsNeedATokens() throws Exception {
    try (AnnotationConfigWebApplicationContext context = start(WithResourceServer.class)) {
      FilterChainProxy proxy = context.getBean(FilterChainProxy.class);
      Recorder token = new Recorder();
      MockHttpServletRequest request = tokenRequest("/token", null);
      proxy.doFilter(request, new MockHttpServletResponse(), token);
      assertTrue(token.called, "the token endpoint is not behind the resource server's chain");

      Recorder other = new Recorder();
      MockHttpServletResponse refused = new MockHttpServletResponse();
      proxy.doFilter(new MockHttpServletRequest("GET", "/posts"), refused, other);
      assertFalse(other.called);
      assertEquals(401, refused.getStatus());
    }
  }
}
