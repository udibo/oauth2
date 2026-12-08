package com.udibo.oauth2.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.JwksTokenReader;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenReader;
import com.udibo.oauth2.servlet.ErrorFormat;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.util.TestPropertyValues;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;

/** The starter's auto-configuration and Spring Security integration. */
class ResourceServerStarterTest {
  private static final Instant LATER = Instant.now().plusSeconds(3600);

  static Token<TokenClient, TokenUser> token(String access) {
    return Token.<TokenClient, TokenUser>builder(Secret.of(access), new TokenClient("app"))
        .user(new TokenUser("u1"))
        .scope(Scope.of("read", "write"))
        .claims(
            Map.of(
                "roles", List.of("editor"),
                "permissions", List.of("posts:write", "ROLE_admin"),
                "org_id", "acme",
                "org_roles", List.of("owner")))
        .accessTokenExpiresAt(LATER)
        .build();
  }

  /** An application that brings its own token reader. */
  @Configuration(proxyBeanMethods = false)
  static class ReaderApp {
    @Bean
    TokenReader<TokenClient, TokenUser> reader() {
      Map<String, Token<TokenClient, TokenUser>> tokens = new HashMap<>();
      tokens.put("t1", token("t1"));
      return tokens::get;
    }
  }

  @AfterEach
  void clearContext() {
    SecurityContextHolder.clearContext();
  }

  /** What a started context looks like: the context, or why it failed to start. */
  private record Started(
      @Nullable ConfigurableApplicationContext context, @Nullable Throwable failure) {
    ConfigurableApplicationContext ok() {
      if (context == null) {
        throw new AssertionError("context failed to start", failure);
      }
      return context;
    }
  }

  /** Builds contexts the way Spring Boot would: application classes first, then the starter. */
  private static final class Runner {
    private final boolean web;
    private final List<Class<?>> user;
    private final List<String> properties;

    Runner(boolean web, List<Class<?>> user, List<String> properties) {
      this.web = web;
      this.user = user;
      this.properties = properties;
    }

    Runner withUserConfiguration(Class<?> type) {
      List<Class<?>> more = new java.util.ArrayList<>(user);
      more.add(type);
      return new Runner(web, more, properties);
    }

    Runner withPropertyValues(String... values) {
      List<String> more = new java.util.ArrayList<>(properties);
      more.addAll(List.of(values));
      return new Runner(web, user, more);
    }

    interface Check {
      void accept(Started started) throws Exception;
    }

    void run(Check check) {
      ConfigurableApplicationContext context;
      List<Class<?>> classes = new java.util.ArrayList<>(user);
      classes.add(UdiboResourceServerAutoConfiguration.class);
      classes.add(UdiboResourceServerSecurityAutoConfiguration.class);
      if (web) {
        AnnotationConfigWebApplicationContext webContext =
            new AnnotationConfigWebApplicationContext();
        webContext.setServletContext(new MockServletContext());
        webContext.register(classes.toArray(Class<?>[]::new));
        context = webContext;
      } else {
        AnnotationConfigApplicationContext plainContext = new AnnotationConfigApplicationContext();
        plainContext.register(classes.toArray(Class<?>[]::new));
        context = plainContext;
      }
      TestPropertyValues.of(properties).applyTo(context);
      Started started;
      try {
        context.refresh();
        started = new Started(context, null);
      } catch (RuntimeException e) {
        started = new Started(null, e);
      }
      try {
        check.accept(started);
      } catch (Exception e) {
        throw new AssertionError(e);
      } finally {
        context.close();
      }
    }
  }

  private final Runner plain = new Runner(false, List.of(), List.of());

  @Test
  void buildsAJwksReaderFromProperties() {
    plain
        .withPropertyValues(
            "udibo.oauth2.resource-server.issuer=https://as.example",
            "udibo.oauth2.resource-server.audience=https://api.example",
            "udibo.oauth2.resource-server.jwks-uri=https://as.example/jwks",
            "udibo.oauth2.resource-server.required-scope=read",
            "udibo.oauth2.resource-server.realm=api",
            "udibo.oauth2.resource-server.clock-skew=5s")
        .run(started -> {
          ConfigurableApplicationContext context = started.ok();
          assertInstanceOf(JwksTokenReader.class, context.getBean(TokenReader.class));
          ResourceServer<?, ?> server = context.getBean(ResourceServer.class);
          assertTrue(
              server
                  .unauthenticated()
                  .headers()
                  .firstValue("WWW-Authenticate")
                  .orElseThrow()
                  .contains("realm=\"api\""));
          assertFalse(context.containsBean("udiboResourceServerFilterChain"));
        });
    plain
        .withPropertyValues("udibo.oauth2.resource-server.issuer=https://as.example")
        .run(started -> {
          ConfigurableApplicationContext context = started.ok();
          assertTrue(context.getBeansOfType(TokenReader.class).isEmpty());
          assertTrue(context.getBeansOfType(ResourceServer.class).isEmpty());
        });
    plain
        .withPropertyValues(
            "udibo.oauth2.resource-server.issuer= ",
            "udibo.oauth2.resource-server.audience=https://api.example")
        .run(started -> assertNull(started.context()));
  }

  @Test
  void dpopNeedsAnOriginAndTheApplicationsBeansWin() {
    plain
        .withUserConfiguration(ReaderApp.class)
        .withPropertyValues("udibo.oauth2.resource-server.dpop.enabled=true")
        .run(started -> assertNull(started.context()));
    plain
        .withUserConfiguration(ReaderApp.class)
        .withPropertyValues(
            "udibo.oauth2.resource-server.dpop.enabled=true",
            "udibo.oauth2.resource-server.dpop.origin=https://api.example")
        .run(started -> {
          ConfigurableApplicationContext context = started.ok();
          assertTrue(
              context
                  .getBean(ResourceServer.class)
                  .unauthenticated()
                  .headers()
                  .firstValue("WWW-Authenticate")
                  .orElseThrow()
                  .contains("DPoP"));
          assertFalse(context.getBean(TokenReader.class) instanceof JwksTokenReader);
        });
  }

  private final Runner web = new Runner(true, List.of(ReaderApp.class), List.of());

  /** Records the authentication the chain saw. */
  private static final class Recorder implements FilterChain {
    @Nullable Authentication seen;
    boolean called;

    @Override
    public void doFilter(ServletRequest request, ServletResponse response) {
      called = true;
      seen = SecurityContextHolder.getContext().getAuthentication();
    }
  }

  private static MockHttpServletRequest get(@Nullable String authorization) {
    MockHttpServletRequest request = new MockHttpServletRequest("GET", "/posts");
    request.setScheme("https");
    request.setServerName("api.example");
    request.setServerPort(443);
    if (authorization != null) {
      request.addHeader("Authorization", authorization);
    }
    return request;
  }

  @Test
  void theDefaultChainAuthenticatesEveryRequest() {
    web.withPropertyValues("udibo.oauth2.resource-server.required-scope=read")
        .run(started -> {
          ConfigurableApplicationContext context = started.ok();
          FilterChainProxy proxy = context.getBean(FilterChainProxy.class);

          MockHttpServletResponse none = new MockHttpServletResponse();
          Recorder skipped = new Recorder();
          proxy.doFilter(get(null), none, skipped);
          assertFalse(skipped.called);
          assertEquals(401, none.getStatus());
          assertEquals("Bearer realm=\"Service\"", none.getHeader("WWW-Authenticate"));
          assertTrue(none.getContentAsString().contains("access_denied"));

          MockHttpServletResponse bad = new MockHttpServletResponse();
          proxy.doFilter(get("Bearer nope"), bad, new Recorder());
          assertEquals(401, bad.getStatus());
          assertTrue(bad.getHeader("WWW-Authenticate").contains("invalid_token"));

          MockHttpServletResponse ok = new MockHttpServletResponse();
          Recorder admitted = new Recorder();
          proxy.doFilter(get("Bearer t1"), ok, admitted);
          assertTrue(admitted.called);
          OAuth2TokenAuthentication auth =
              assertInstanceOf(OAuth2TokenAuthentication.class, admitted.seen);
          assertEquals("u1", auth.getName());
          assertNull(auth.getCredentials());
          assertEquals("app", auth.token().client().id());
          assertSame(auth.token(), auth.getPrincipal());
          assertTrue(auth.authorization().can("posts:write"));
          Set<String> authorities =
              auth.getAuthorities().stream()
                  .map(GrantedAuthority::getAuthority)
                  .collect(Collectors.toSet());
          assertEquals(
              Set.of(
                  "SCOPE_read",
                  "SCOPE_write",
                  "ROLE_editor",
                  "PERMISSION_posts:write",
                  "PERMISSION_ROLE_admin",
                  "ORG_ROLE_owner"),
              authorities,
              "a permission spelled like a role stays a permission");
          assertEquals(200, ok.getStatus());
        });
    web.withPropertyValues("udibo.oauth2.resource-server.required-scope=admin")
        .run(started -> {
          ConfigurableApplicationContext context = started.ok();
          MockHttpServletResponse scope = new MockHttpServletResponse();
          context.getBean(FilterChainProxy.class).doFilter(get("Bearer t1"), scope, new Recorder());
          assertEquals(403, scope.getStatus());
          assertTrue(scope.getHeader("WWW-Authenticate").contains("insufficient_scope"));
        });
  }

  @Test
  void anApplicationChainReplacesTheDefault() {
    web.withUserConfiguration(OwnChain.class)
        .run(started -> {
          ConfigurableApplicationContext context = started.ok();
          assertFalse(context.containsBean("udiboResourceServerFilterChain"));
          MockHttpServletResponse open = new MockHttpServletResponse();
          Recorder recorder = new Recorder();
          context.getBean(FilterChainProxy.class).doFilter(get(null), open, recorder);
          assertTrue(recorder.called, "the application's chain permits anonymous requests");
        });
  }

  /** An application chain that permits everything. */
  @Configuration(proxyBeanMethods = false)
  @org.springframework.security.config.annotation.web.configuration.EnableWebSecurity
  static class OwnChain {
    @Bean
    org.springframework.security.web.SecurityFilterChain own(
        org.springframework.security.config.annotation.web.builders.HttpSecurity http)
        throws Exception {
      http.authorizeHttpRequests(r -> r.anyRequest().permitAll())
          .with(
              new UdiboResourceServerConfigurer().errorFormat(ErrorFormat.PROBLEM_DETAILS),
              org.springframework.security.config.Customizer.withDefaults());
      return http.build();
    }
  }

  @Test
  void filterHandlersAndConfigurerWorkOnTheirOwn() throws Exception {
    Map<String, Token<TokenClient, TokenUser>> tokens = new HashMap<>();
    tokens.put("t1", token("t1"));
    AtomicReference<Exception> failure = new AtomicReference<>();
    TokenReader<TokenClient, TokenUser> reader =
        access -> {
          Exception e = failure.get();
          if (e != null) {
            throw e;
          }
          return tokens.get(access);
        };
    ResourceServer<TokenClient, TokenUser> server = ResourceServer.builder(reader).build();
    ResourceServerAuthenticationFilter filter =
        new ResourceServerAuthenticationFilter(server, ErrorFormat.PROBLEM_DETAILS, true);
    filter.setSecurityContextHolderStrategy(SecurityContextHolder.getContextHolderStrategy());

    MockHttpServletRequest form = new MockHttpServletRequest("POST", "/posts");
    form.setContentType("application/x-www-form-urlencoded");
    form.setContent("access_token=t1".getBytes(java.nio.charset.StandardCharsets.UTF_8));
    form.addHeader("Content-Type", "application/x-www-form-urlencoded");
    form.addParameter("access_token", "t1");
    Recorder recorder = new Recorder();
    filter.doFilter(form, new MockHttpServletResponse(), recorder);
    assertInstanceOf(OAuth2TokenAuthentication.class, recorder.seen);

    MockHttpServletResponse problem = new MockHttpServletResponse();
    filter.doFilter(get("Bearer nope"), problem, new Recorder());
    assertEquals(401, problem.getStatus());
    assertTrue(problem.getContentAsString().contains("\"status\":401"));

    failure.set(new IllegalStateException("down"));
    assertThrows(
        ServletException.class,
        () -> filter.doFilter(get("Bearer t1"), new MockHttpServletResponse(), new Recorder()));
    failure.set(new InterruptedException());
    assertThrows(
        ServletException.class,
        () -> filter.doFilter(get("Bearer t1"), new MockHttpServletResponse(), new Recorder()));
    assertTrue(Thread.interrupted());

    MockHttpServletResponse entry = new MockHttpServletResponse();
    new OAuth2AuthenticationEntryPoint(server, ErrorFormat.OAUTH2)
        .commence(get(null), entry, new InsufficientAuthenticationException("none"));
    assertEquals(401, entry.getStatus());
    MockHttpServletResponse denied = new MockHttpServletResponse();
    new OAuth2AccessDeniedHandler(ErrorFormat.OAUTH2)
        .handle(get(null), denied, new AccessDeniedException("no"));
    assertEquals(403, denied.getStatus());
    assertNull(denied.getHeader("WWW-Authenticate"));
    assertTrue(denied.getContentAsString().contains("insufficient_permissions"));

    OAuth2TokenAuthentication machine =
        new OAuth2TokenAuthentication(
            Token.<TokenClient, TokenUser>builder(Secret.of("m"), new TokenClient("svc"))
                .accessTokenExpiresAt(LATER)
                .build());
    assertEquals("svc", machine.getName());
    assertTrue(machine.getAuthorities().isEmpty());
  }

  @Test
  void projectionsAndRequiredValues() {
    assertEquals(
        new TokenClient("app"),
        UdiboResourceServerAutoConfiguration.client(Map.of("client_id", "app")));
    assertNull(UdiboResourceServerAutoConfiguration.client(Map.of("client_id", 7)));
    assertEquals(
        new TokenUser("u1"), UdiboResourceServerAutoConfiguration.user(Map.of("sub", "u1")));
    assertNull(UdiboResourceServerAutoConfiguration.user(Map.of()));
    assertEquals("x", UdiboResourceServerAutoConfiguration.require("x", "issuer"));
    assertThrows(
        IllegalStateException.class,
        () -> UdiboResourceServerAutoConfiguration.require(null, "issuer"));
    assertThrows(
        IllegalStateException.class,
        () -> UdiboResourceServerAutoConfiguration.require(" ", "issuer"));
  }

  @Test
  void aBlankScopeRequiresNothing() {
    web.withPropertyValues("udibo.oauth2.resource-server.required-scope= ")
        .run(started -> {
          MockHttpServletResponse ok = new MockHttpServletResponse();
          Recorder admitted = new Recorder();
          started.ok().getBean(FilterChainProxy.class).doFilter(get("Bearer t1"), ok, admitted);
          assertTrue(admitted.called);
        });
  }

  /** A chain that names its resource server and turns off the handlers the configurer sets. */
  @Configuration(proxyBeanMethods = false)
  @org.springframework.security.config.annotation.web.configuration.EnableWebSecurity
  static class BareChain {
    @Bean
    org.springframework.security.web.SecurityFilterChain bare(
        org.springframework.security.config.annotation.web.builders.HttpSecurity http)
        throws Exception {
      ResourceServer<TokenClient, TokenUser> server =
          ResourceServer.<TokenClient, TokenUser>builder(access -> null).realm("bare").build();
      http.exceptionHandling(e -> e.disable())
          .sessionManagement(s -> s.disable())
          .with(
              new UdiboResourceServerConfigurer().resourceServer(server),
              org.springframework.security.config.Customizer.withDefaults());
      return http.build();
    }
  }

  @Test
  void aGivenServerWinsAndDisabledHandlersStayOff() {
    new Runner(true, List.of(BareChain.class), List.of())
        .run(started -> {
          ConfigurableApplicationContext context = started.ok();
          assertTrue(context.getBeansOfType(ResourceServer.class).isEmpty());
          MockHttpServletResponse bad = new MockHttpServletResponse();
          context.getBean(FilterChainProxy.class).doFilter(get("Bearer x"), bad, new Recorder());
          assertEquals(401, bad.getStatus());
          assertTrue(bad.getHeader("WWW-Authenticate").contains("realm=\"bare\""));
        });
  }

  @Test
  void propertiesHaveSafeDefaults() {
    UdiboResourceServerProperties properties = new UdiboResourceServerProperties();
    assertFalse(properties.isFormBodyTokens());
    assertFalse(properties.getDpop().isEnabled());
    assertNull(properties.getDpop().getOrigin());
    assertEquals(java.time.Duration.ZERO, properties.getClockSkew());
    properties.setFormBodyTokens(true);
    assertTrue(properties.isFormBodyTokens());
  }
}
