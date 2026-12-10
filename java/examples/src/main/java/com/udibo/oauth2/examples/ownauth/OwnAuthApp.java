package com.udibo.oauth2.examples.ownauth;

import com.udibo.oauth2.AuthorizationCodeGrant;
import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.AuthorizationServerContext;
import com.udibo.oauth2.AuthorizationServerEndpoint;
import com.udibo.oauth2.ClientCredentialsGrant;
import com.udibo.oauth2.ConsentHandler;
import com.udibo.oauth2.DeviceAuthorizationGrant;
import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.RefreshTokenGrant;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.UserAuthenticator;
import com.udibo.oauth2.bff.AuthRequestStorageFactory;
import com.udibo.oauth2.bff.Bff;
import com.udibo.oauth2.bff.BffCookieOptions;
import com.udibo.oauth2.bff.CookieOptions;
import com.udibo.oauth2.bff.MemorySessionStore;
import com.udibo.oauth2.identity.DeliveryHooks;
import com.udibo.oauth2.identity.IdentityService;
import com.udibo.oauth2.identity.PasswordIdentityService;
import com.udibo.oauth2.identity.PasswordPolicy;
import com.udibo.oauth2.identity.TokenFlowService;
import com.udibo.oauth2.identity.TokenPurpose;
import com.udibo.oauth2.servlet.BffProtectFilter;
import com.udibo.oauth2.servlet.BffServlet;
import com.udibo.oauth2.testing.MemoryAuthorizationCodeService;
import com.udibo.oauth2.testing.MemoryClientService;
import com.udibo.oauth2.testing.MemoryDeviceAuthorizationService;
import com.udibo.oauth2.testing.MemoryTokenFlowStore;
import com.udibo.oauth2.testing.MemoryTokenStore;
import com.udibo.oauth2.testing.MemoryUserService;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.List;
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
 * One Spring Boot process that runs its own authorization server, sign-in pages, a
 * backend-for-frontend and a resource server: the app is also the identity provider.
 *
 * <ul>
 *   <li>{@code /}: a page that signs in and calls the API, showing how scope governs access.
 *   <li>{@code /login}, {@code /create-account}, {@code /logout}: the identity provider's own
 *       pages, over the identity artifact's {@link IdentityService}.
 *   <li>{@code /consent}: records the user's consent decision server-side, once.
 *   <li>{@code /device}: the device-code verification page (RFC 8628).
 *   <li>{@code /oauth2/*}: every OAuth 2.0 endpoint, served by the Spring Boot starter.
 *   <li>{@code /auth/*}: the BFF's browser-facing routes.
 *   <li>{@code /api/*}: protected routes; the BFF turns the session cookie into a bearer token and
 *       the resource server checks it, all in-process.
 * </ul>
 *
 * <p>Everything is in memory and is lost when the process stops.
 */
@SpringBootApplication
public class OwnAuthApp {
  /** The page's client secret, which the BFF holds. */
  public static final String CLIENT_SECRET = "spa-secret";

  /** Created by Spring. */
  public OwnAuthApp() {}

  @Bean
  Clock clock() {
    return Clock.systemUTC();
  }

  @Bean
  IdpSessions idpSessions(Clock clock) {
    return new IdpSessions(clock);
  }

  @Bean
  Consents consents(Clock clock) {
    return new Consents(clock);
  }

  @Bean
  DemoUsers demoUsers() {
    DemoUsers users = new DemoUsers();
    PasswordIdentityService hasher = new PasswordIdentityService();
    for (DemoUser user : List.of(DemoUser.ADMIN, DemoUser.STANDARD)) {
      users.seed(user, hasher.hash(Secret.of("password")));
    }
    return users;
  }

  @Bean
  MemoryAuthorizationCodeService<DemoClient, DemoUser> plainCodes() {
    return MemoryAuthorizationCodeService.create();
  }

  @Bean
  MemoryDeviceAuthorizationService<DemoClient, DemoUser> plainDevices() {
    return MemoryDeviceAuthorizationService.create();
  }

  @Bean
  MemoryTokenStore<DemoClient, DemoUser> tokenStore(
      MemoryAuthorizationCodeService<DemoClient, DemoUser> plainCodes,
      MemoryDeviceAuthorizationService<DemoClient, DemoUser> plainDevices,
      Clock clock) {
    return MemoryTokenStore.create(plainCodes, plainDevices, clock);
  }

  @Bean
  SessionBoundCodes sessionBoundCodes(
      MemoryAuthorizationCodeService<DemoClient, DemoUser> plainCodes, IdpSessions sessions) {
    return new SessionBoundCodes(plainCodes, sessions);
  }

  @Bean
  SessionBoundDevices sessionBoundDevices(
      MemoryDeviceAuthorizationService<DemoClient, DemoUser> plainDevices, IdpSessions sessions) {
    return new SessionBoundDevices(plainDevices, sessions);
  }

  @Bean
  Services services(
      OwnAuthConfig config,
      MemoryTokenStore<DemoClient, DemoUser> tokens,
      SessionBoundCodes codes,
      SessionBoundDevices devices) {
    MemoryClientService<DemoClient, DemoUser> clients =
        MemoryClientService.create(MemoryUserService.<DemoUser>create());
    clients.register(DemoClient.spa(config), Secret.of(CLIENT_SECRET), null);
    return new Services(
        clients, tokens, new DemoTokenPolicy(), TokenGenerator.opaque(), codes, devices);
  }

  /**
   * The authorization server. The starter serves it below {@code /oauth2} with the {@link
   * UserAuthenticator} and {@link ConsentHandler} beans.
   */
  @Bean
  AuthorizationServer<DemoClient, DemoUser, Services> authorizationServer(
      OwnAuthConfig config, Services services) {
    String issuer = config.publicUrl();
    AuthorizationServerContext.Builder<Services> context =
        AuthorizationServerContext.builder(services)
            .issuer(issuer)
            .verificationUri(issuer + "/device")
            .scopesSupported(List.of("read", "write", "admin"));
    for (AuthorizationServerEndpoint endpoint :
        List.of(
            AuthorizationServerEndpoint.AUTHORIZATION,
            AuthorizationServerEndpoint.TOKEN,
            AuthorizationServerEndpoint.REVOCATION,
            AuthorizationServerEndpoint.INTROSPECTION,
            AuthorizationServerEndpoint.DEVICE_AUTHORIZATION)) {
      context.endpoint(endpoint, issuer + "/oauth2" + endpoint.path());
    }
    return AuthorizationServer.<DemoClient, DemoUser, Services>builder(context.build())
        .grant(
            AuthorizationCodeGrant.<DemoClient, DemoUser>builder().allowRefreshToken(true).build())
        .grant(ClientCredentialsGrant.<DemoClient, DemoUser>builder().build())
        .grant(RefreshTokenGrant.<DemoClient, DemoUser>builder().build())
        .grant(
            DeviceAuthorizationGrant.<DemoClient, DemoUser>builder()
                .allowRefreshToken(true)
                .build())
        .build();
  }

  @Bean
  UserAuthenticator<DemoClient, DemoUser> signIn(
      IdpSessions sessions, DemoUsers users, Clock clock) {
    return new SignIn(sessions, users, clock);
  }

  @Bean
  ConsentHandler<DemoClient, DemoUser> approval(Consents consents) {
    return new Approval(consents);
  }

  /** The resource server, reading the token store directly: no introspection round trip. */
  @Bean
  ResourceServer<DemoClient, DemoUser> resourceServer(
      MemoryTokenStore<DemoClient, DemoUser> tokens, Clock clock) {
    return ResourceServer.builder(tokens).realm("App with own auth").clock(clock).build();
  }

  @Bean
  MemorySessionStore bffSessions(Clock clock) {
    return MemorySessionStore.builder().clock(clock).build();
  }

  /**
   * The BFF. Its client holds the secret and reaches the token endpoint in-process through {@link
   * AuthorizationServer#localTransport}, with no socket round trip. This server issues no ID
   * tokens, so the session's user comes from the token store; a BFF in front of another OpenID
   * provider would read the ID token or call UserInfo instead.
   */
  @Bean
  Bff bff(
      OwnAuthConfig config,
      AuthorizationServer<DemoClient, DemoUser, Services> server,
      MemorySessionStore sessions,
      MemoryTokenStore<DemoClient, DemoUser> tokens,
      Clock clock) {
    String issuer = config.publicUrl();
    DirectClient client =
        DirectClient.builder(DemoClient.ID)
            .issuer(issuer)
            .clientSecret(Secret.of(CLIENT_SECRET))
            .transport(server.localTransport())
            // The default issuer is plain HTTP on loopback; production serves HTTPS.
            .allowLoopbackHttp(true)
            .clock(clock)
            .build();
    return Bff.builder(
            client, issuer + "/auth/callback", sessions, AuthRequestStorageFactory.memory())
        .defaultReturnTo("/")
        .scope("read write admin")
        .resolveUser((clientToken, idTokenClaims) -> {
          Token<DemoClient, DemoUser> token = tokens.getToken(clientToken.accessToken().expose());
          DemoUser user = token == null ? null : token.user();
          if (user == null) {
            return null;
          }
          Map<String, @Nullable Object> claims = new LinkedHashMap<>();
          claims.put("sub", user.id());
          claims.put("username", user.login());
          claims.put("name", user.name());
          return claims;
        })
        .cookie(
            BffCookieOptions.DEFAULTS.withCookie(
                CookieOptions.DEFAULTS.withSecure(issuer.startsWith("https:"))))
        .clock(clock)
        .build();
  }

  @Bean
  Mailbox mailbox() {
    return new Mailbox();
  }

  /** Single-use reset and verification tokens, hashed at rest. */
  @Bean
  TokenFlowService flowTokens(Clock clock) {
    return new TokenFlowService(new MemoryTokenFlowStore(), clock);
  }

  @Bean
  AppSessions appSessions(
      IdpSessions idp,
      SessionBoundCodes codes,
      SessionBoundDevices devices,
      MemoryTokenStore<DemoClient, DemoUser> tokens,
      MemorySessionStore bffSessions) {
    return new AppSessions(idp, codes, devices, tokens, bffSessions);
  }

  /**
   * Sign-in, sign-up, password reset and email verification. A completed reset ends every session
   * the user had through {@link AppSessions}; links go to the console through {@link Mailbox}.
   */
  @Bean
  IdentityService<DemoUser> identityService(
      OwnAuthConfig config,
      DemoUsers users,
      TokenFlowService flowTokens,
      AppSessions sessions,
      Mailbox mailbox,
      Clock clock) {
    return IdentityService.builder(users)
        .tokens(flowTokens)
        .sessions(sessions)
        .delivery(
            DeliveryHooks.builder()
                .sendPasswordReset(mailbox.hook(TokenPurpose.PASSWORD_RESET))
                .sendEmailVerification(mailbox.hook(TokenPurpose.EMAIL_VERIFICATION))
                .build())
        .baseUrl(config.publicUrl())
        .passwordPolicy(PasswordPolicy.builder().minLength(8).build())
        .clock(clock)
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

  private static FilterRegistrationBean<BffProtectFilter<DemoClient, DemoUser>> protect(
      Bff bff, ResourceServer<DemoClient, DemoUser> resource, @Nullable Scope scope, String path) {
    FilterRegistrationBean<BffProtectFilter<DemoClient, DemoUser>> registration =
        new FilterRegistrationBean<>(BffProtectFilter.builder(bff, resource).scope(scope).build());
    registration.addUrlPatterns(path);
    registration.setName("protect " + path);
    return registration;
  }

  @Bean
  FilterRegistrationBean<BffProtectFilter<DemoClient, DemoUser>> protectMe(
      Bff bff, ResourceServer<DemoClient, DemoUser> resource) {
    return protect(bff, resource, null, "/api/me");
  }

  @Bean
  FilterRegistrationBean<BffProtectFilter<DemoClient, DemoUser>> protectWrite(
      Bff bff, ResourceServer<DemoClient, DemoUser> resource) {
    return protect(bff, resource, Scope.of("write"), "/api/write");
  }

  @Bean
  FilterRegistrationBean<BffProtectFilter<DemoClient, DemoUser>> protectAdmin(
      Bff bff, ResourceServer<DemoClient, DemoUser> resource) {
    return protect(bff, resource, Scope.of("admin"), "/api/admin");
  }

  @Bean
  FilterRegistrationBean<AuthorizeRequestFilter> authorizeRequestFilter(IdpSessions sessions) {
    FilterRegistrationBean<AuthorizeRequestFilter> registration =
        new FilterRegistrationBean<>(new AuthorizeRequestFilter(sessions));
    registration.addUrlPatterns("/oauth2/authorize", "/device");
    return registration;
  }

  /**
   * Every route checks its own credential (the BFF, the resource server or the IDP session), so
   * Spring Security lets requests through. The BFF's routes carry their own CSRF check; a real app
   * also protects its sign-in and consent forms against cross-site posts.
   */
  @Bean
  SecurityFilterChain routes(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(requests -> requests.anyRequest().permitAll())
        .csrf(csrf -> csrf.disable())
        // The app serves its own /login and /logout.
        .formLogin(form -> form.disable())
        .logout(logout -> logout.disable());
    return http.build();
  }

  /**
   * Starts the app.
   *
   * @param config the settings
   * @param args Spring Boot arguments
   * @return the running context
   */
  public static ConfigurableApplicationContext start(OwnAuthConfig config, String... args) {
    SpringApplication app = new SpringApplication(OwnAuthApp.class);
    app.setDefaultProperties(
        Map.of(
            "server.address",
            config.host(),
            "server.port",
            Integer.toString(config.port()),
            "spring.main.banner-mode",
            "off",
            "udibo.oauth2.authorization-server.path",
            "/oauth2"));
    app.addInitializers(
        context -> context.getBeanFactory().registerSingleton("ownAuthConfig", config));
    return app.run(args);
  }

  /**
   * Runs the app with settings from the environment.
   *
   * @param args Spring Boot arguments
   */
  public static void main(String[] args) {
    start(OwnAuthConfig.fromEnv(System::getenv), args);
  }
}
