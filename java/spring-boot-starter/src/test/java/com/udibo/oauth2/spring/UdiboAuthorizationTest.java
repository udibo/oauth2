package com.udibo.oauth2.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.RequireConditions;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenReader;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;

/** Per-route conditions through {@link UdiboAuthorization}, and method security on authorities. */
class UdiboAuthorizationTest {
  @AfterEach
  void clearContext() {
    SecurityContextHolder.clearContext();
  }

  static ResourceServer<TokenClient, TokenUser> server() {
    TokenReader<TokenClient, TokenUser> reader =
        access -> access.equals("t1") ? ResourceServerStarterTest.token("t1") : null;
    return ResourceServer.builder(reader).build();
  }

  /** Routes with different conditions. */
  @Configuration(proxyBeanMethods = false)
  @EnableWebSecurity
  static class Routes {
    @Bean
    ResourceServer<TokenClient, TokenUser> resourceServer() {
      return server();
    }

    @Bean
    SecurityFilterChain routes(HttpSecurity http, ResourceServer<TokenClient, TokenUser> server)
        throws Exception {
      http.authorizeHttpRequests(r ->
              r.requestMatchers("/public")
                  .permitAll()
                  .requestMatchers("/write")
                  .access(UdiboAuthorization.scope(server, "write"))
                  .requestMatchers("/admin")
                  .access(UdiboAuthorization.scope(server, "admin"))
                  .requestMatchers("/editor")
                  .access(
                      UdiboAuthorization.require(
                          server, RequireConditions.builder().role("editor").build()))
                  .requestMatchers("/owner")
                  .access(
                      UdiboAuthorization.require(
                          server, RequireConditions.builder().role("owner").build()))
                  .requestMatchers("/authority")
                  .hasAuthority("SCOPE_admin")
                  .anyRequest()
                  .authenticated())
          .csrf(c -> c.disable())
          .with(new UdiboResourceServerConfigurer(), Customizer.withDefaults());
      return http.build();
    }
  }

  private static final class Passed implements FilterChain {
    boolean called;

    @Override
    public void doFilter(ServletRequest request, ServletResponse response) {
      called = true;
    }
  }

  private static MockHttpServletResponse call(
      FilterChainProxy proxy, String path, String authorization, boolean[] passed)
      throws Exception {
    MockHttpServletRequest request = new MockHttpServletRequest("GET", path);
    request.setServletPath(path);
    if (!authorization.isEmpty()) {
      request.addHeader("Authorization", authorization);
    }
    MockHttpServletResponse response = new MockHttpServletResponse();
    Passed chain = new Passed();
    proxy.doFilter(request, response, chain);
    passed[0] = chain.called;
    return response;
  }

  @Test
  void eachRouteAnswersAsTheResourceServerWould() throws Exception {
    try (AnnotationConfigWebApplicationContext context =
        new AnnotationConfigWebApplicationContext()) {
      context.setServletContext(new MockServletContext());
      context.register(Routes.class);
      context.refresh();
      FilterChainProxy proxy = context.getBean(FilterChainProxy.class);
      boolean[] passed = new boolean[1];

      assertEquals(200, call(proxy, "/public", "", passed).getStatus());
      assertTrue(passed[0]);
      MockHttpServletResponse anonymous = call(proxy, "/private", "", passed);
      assertFalse(passed[0]);
      assertEquals(401, anonymous.getStatus());
      assertEquals("Bearer realm=\"Service\"", anonymous.getHeader("WWW-Authenticate"));
      assertEquals(401, call(proxy, "/write", "", passed).getStatus());

      call(proxy, "/write", "Bearer t1", passed);
      assertTrue(passed[0]);
      MockHttpServletResponse admin = call(proxy, "/admin", "Bearer t1", passed);
      assertFalse(passed[0]);
      assertEquals(403, admin.getStatus());
      String challenge = admin.getHeader("WWW-Authenticate");
      assertTrue(challenge.contains("insufficient_scope"), challenge);
      assertTrue(challenge.contains("scope=\"admin\""), challenge);

      call(proxy, "/editor", "Bearer t1", passed);
      assertTrue(passed[0]);
      MockHttpServletResponse owner = call(proxy, "/owner", "Bearer t1", passed);
      assertEquals(403, owner.getStatus());
      assertNull(owner.getHeader("WWW-Authenticate"));
      assertTrue(owner.getContentAsString().contains("insufficient_permissions"));

      MockHttpServletResponse authority = call(proxy, "/authority", "Bearer t1", passed);
      assertEquals(403, authority.getStatus());
      assertNull(authority.getHeader("WWW-Authenticate"));
    }
  }

  @Test
  void anotherAuthenticationIsRefused() {
    UdiboAuthorization<Object> manager = UdiboAuthorization.scope(server(), "read");
    assertFalse(
        manager
            .authorize(() -> new TestingAuthenticationToken("u", "p"), new Object())
            .isGranted());
    assertFalse(manager.authorize(() -> null, new Object()).isGranted());
    Token<TokenClient, TokenUser> token = ResourceServerStarterTest.token("t1");
    assertTrue(
        manager.authorize(() -> new OAuth2TokenAuthentication(token), new Object()).isGranted());
  }

  /** A service guarded by method security. */
  static class Posts {
    @PreAuthorize("hasAuthority('PERMISSION_posts:write')")
    String write() {
      return "written";
    }

    @PreAuthorize("hasRole('admin')")
    String purge() {
      return "purged";
    }
  }

  /** Method security over the token's authorities. */
  @Configuration(proxyBeanMethods = false)
  @EnableMethodSecurity
  static class Methods {
    @Bean
    Posts posts() {
      return new Posts();
    }
  }

  @Test
  void methodSecurityReadsTheTokensAuthorities() {
    try (AnnotationConfigApplicationContext context =
        new AnnotationConfigApplicationContext(Methods.class)) {
      Posts posts = context.getBean(Posts.class);
      SecurityContextHolder.getContext()
          .setAuthentication(new OAuth2TokenAuthentication(ResourceServerStarterTest.token("t1")));
      assertEquals("written", posts.write());
      assertThrows(AccessDeniedException.class, posts::purge);
    }
  }
}
