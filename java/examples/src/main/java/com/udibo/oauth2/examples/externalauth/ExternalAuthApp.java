package com.udibo.oauth2.examples.externalauth;

import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.bff.AuthRequestStorageFactory;
import com.udibo.oauth2.bff.Bff;
import com.udibo.oauth2.bff.BffCookieOptions;
import com.udibo.oauth2.bff.CookieOptions;
import com.udibo.oauth2.bff.MemorySessionStore;
import com.udibo.oauth2.bff.ProxyOptions;
import com.udibo.oauth2.servlet.BffProtectFilter;
import com.udibo.oauth2.servlet.BffProxyServlet;
import com.udibo.oauth2.servlet.BffServlet;
import java.util.LinkedHashMap;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

/**
 * One Spring Boot process with a page, a BFF and a resource server that leaves sign-in to an
 * external identity provider, reached over real HTTP. Its shape matches {@code app-with-own-auth},
 * with three differences:
 *
 * <ul>
 *   <li>The BFF's {@link DirectClient} reaches the identity provider's endpoints over the network
 *       instead of calling an in-process authorization server.
 *   <li>The resource server checks tokens by introspection (RFC 7662) at the identity provider.
 *   <li>The sign-in, consent and device pages live at the identity provider, so this app has no
 *       {@code /oauth2} routes of its own.
 * </ul>
 *
 * <p>{@code /remote-api/*} shows the other topology: the API is a separate service (the {@code
 * api-service} example by default), so the BFF forwards the call with the session's access token
 * attached and passes the answer back.
 */
@SpringBootApplication
public class ExternalAuthApp {
  /** Created by Spring. */
  public ExternalAuthApp() {}

  /** The resource server, checking each token with the configured token reader. */
  @Bean
  ResourceServer<ExternalClient, ExternalUser> resourceServer(ExternalAuthParts parts) {
    return ResourceServer.builder(parts.tokens()).realm("App with External Auth").build();
  }

  @Bean
  MemorySessionStore bffSessions() {
    return MemorySessionStore.create();
  }

  /**
   * The BFF. Its client holds the secret and sends the code exchange and refreshes to the identity
   * provider. The endpoints are named here rather than discovered, so the app starts without the
   * identity provider running. The session's user comes from introspection, since the local
   * identity provider issues no ID tokens; an OpenID provider's ID token or UserInfo is the usual
   * source.
   */
  @Bean
  Bff bff(ExternalAuthConfig config, ExternalAuthParts parts, MemorySessionStore sessions) {
    String idp = config.idpBaseUrl();
    DirectClient client =
        DirectClient.builder(config.idpClientId())
            .issuer(idp)
            .clientSecret(config.idpClientSecret())
            .endpoint("authorization_endpoint", idp + "/oauth2/authorize")
            .endpoint("token_endpoint", idp + "/oauth2/token")
            .endpoint("revocation_endpoint", idp + "/oauth2/revoke")
            // The local identity provider runs on loopback over HTTP; drop both in production.
            .allowLoopbackHttp(true)
            .allowPrivateNetwork(true)
            .build();
    return Bff.builder(
            client,
            config.publicUrl() + "/auth/callback",
            sessions,
            AuthRequestStorageFactory.memory())
        .defaultReturnTo("/")
        .scope("read write admin")
        .resolveUser((tokens, idTokenClaims) -> {
          Token<ExternalClient, ExternalUser> token =
              parts.tokens().getToken(tokens.accessToken().expose());
          ExternalUser user = token == null ? null : token.user();
          if (user == null) {
            return null;
          }
          Map<String, @Nullable Object> claims = new LinkedHashMap<>();
          claims.put("sub", user.id());
          if (user.login() != null) {
            claims.put("username", user.login());
          }
          return claims;
        })
        .cookie(
            BffCookieOptions.DEFAULTS.withCookie(
                CookieOptions.DEFAULTS.withSecure(config.publicUrl().startsWith("https:"))))
        .build();
  }

  @Bean
  ServletRegistrationBean<BffServlet> bffServlet(Bff bff) {
    ServletRegistrationBean<BffServlet> registration =
        new ServletRegistrationBean<>(
            new BffServlet(bff), BffServlet.urlPatterns(bff).toArray(String[]::new));
    registration.setName("bff");
    return registration;
  }

  /**
   * {@code /remote-api/*} forwarded to the API service with the session's access token attached.
   * The BFF's CSRF check stays on: a catch-all proxy is what a cross-site page would most like to
   * reach.
   */
  @Bean
  ServletRegistrationBean<BffProxyServlet> remoteApi(
      Bff bff, ExternalAuthConfig config, ExternalAuthParts parts) {
    ProxyOptions options =
        ProxyOptions.DEFAULTS.withStripPrefix("/remote-api").withTransport(parts.proxyTransport());
    ServletRegistrationBean<BffProxyServlet> registration =
        new ServletRegistrationBean<>(
            new BffProxyServlet(bff.proxy(config.apiServiceUrl(), options)), "/remote-api/*");
    registration.setName("remote-api");
    return registration;
  }

  private static FilterRegistrationBean<BffProtectFilter<ExternalClient, ExternalUser>> protect(
      Bff bff,
      ResourceServer<ExternalClient, ExternalUser> resource,
      @Nullable Scope scope,
      String path) {
    FilterRegistrationBean<BffProtectFilter<ExternalClient, ExternalUser>> registration =
        new FilterRegistrationBean<>(BffProtectFilter.builder(bff, resource).scope(scope).build());
    registration.addUrlPatterns(path);
    registration.setName("protect " + path);
    return registration;
  }

  @Bean
  FilterRegistrationBean<BffProtectFilter<ExternalClient, ExternalUser>> protectMe(
      Bff bff, ResourceServer<ExternalClient, ExternalUser> resource) {
    return protect(bff, resource, null, "/api/me");
  }

  @Bean
  FilterRegistrationBean<BffProtectFilter<ExternalClient, ExternalUser>> protectWrite(
      Bff bff, ResourceServer<ExternalClient, ExternalUser> resource) {
    return protect(bff, resource, Scope.of("write"), "/api/write");
  }

  @Bean
  FilterRegistrationBean<BffProtectFilter<ExternalClient, ExternalUser>> protectAdmin(
      Bff bff, ResourceServer<ExternalClient, ExternalUser> resource) {
    return protect(bff, resource, Scope.of("admin"), "/api/admin");
  }

  /**
   * Every route checks its own credential through the BFF, so Spring Security lets requests
   * through. The BFF's routes carry their own CSRF check.
   */
  @Bean
  SecurityFilterChain routes(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(requests -> requests.anyRequest().permitAll())
        .csrf(csrf -> csrf.disable())
        .formLogin(form -> form.disable())
        .logout(logout -> logout.disable());
    return http.build();
  }

  /**
   * Starts the app.
   *
   * @param config the settings
   * @param parts the token reader and proxy transport
   * @param args Spring Boot arguments
   * @return the running context
   */
  public static ConfigurableApplicationContext start(
      ExternalAuthConfig config, ExternalAuthParts parts, String... args) {
    SpringApplication app = new SpringApplication(ExternalAuthApp.class);
    app.setDefaultProperties(
        Map.of(
            "server.address", config.host(),
            "server.port", Integer.toString(config.port()),
            "spring.main.banner-mode", "off"));
    app.addInitializers(context -> {
      context.getBeanFactory().registerSingleton("externalAuthConfig", config);
      context.getBeanFactory().registerSingleton("externalAuthParts", parts);
    });
    return app.run(args);
  }

  /**
   * Runs the app with settings from the environment.
   *
   * @param args Spring Boot arguments
   */
  public static void main(String[] args) {
    ExternalAuthConfig config = ExternalAuthConfig.fromEnv(System::getenv);
    start(config, ExternalAuthParts.network(config), args);
  }
}
