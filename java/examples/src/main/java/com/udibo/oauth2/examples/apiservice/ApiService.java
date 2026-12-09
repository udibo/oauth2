package com.udibo.oauth2.examples.apiservice;

import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.IntrospectionTokenReader;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.TokenReader;
import com.udibo.oauth2.spring.TokenClient;
import com.udibo.oauth2.spring.TokenUser;
import com.udibo.oauth2.spring.UdiboAuthorization;
import com.udibo.oauth2.spring.UdiboResourceServerConfigurer;
import java.util.Map;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

/**
 * A standalone API whose routes are gated by access tokens an outside authorization server issues.
 * Tokens are checked by introspection, and each route shows a different requirement:
 *
 * <ul>
 *   <li>{@code GET /api/public}: no token required
 *   <li>{@code GET /api/private}: any valid token
 *   <li>{@code GET /api/write}: the token must carry {@code write}
 *   <li>{@code GET /api/admin}: the token must carry {@code admin}
 * </ul>
 */
@SpringBootApplication
public class ApiService {
  /** Created by Spring. */
  public ApiService() {}

  /**
   * Introspects each token at the authorization server, as the confidential client this service is
   * registered as. The starter builds the {@link ResourceServer} over it.
   *
   * @param config the settings
   * @return the token reader
   */
  @Bean
  TokenReader<TokenClient, TokenUser> tokenReader(ApiServiceConfig config) {
    DirectClient introspector =
        DirectClient.builder(config.clientId())
            .issuer(config.authServerUrl())
            .clientSecret(config.clientSecret())
            // The development identity provider runs on loopback over HTTP; drop both in
            // production.
            .allowLoopbackHttp(true)
            .allowPrivateNetwork(true)
            .build();
    return IntrospectionTokenReader.<TokenClient, TokenUser>builder(introspector)
        .client(claims -> claims.get("client_id") instanceof String id ? new TokenClient(id) : null)
        .user(claims -> claims.get("sub") instanceof String sub ? new TokenUser(sub) : null)
        .build();
  }

  /**
   * The routes and what each requires. A missing scope answers 403 with an {@code
   * insufficient_scope} challenge naming it; a request without a token answers 401.
   *
   * @param http the builder
   * @param server the resource server
   * @return the chain
   * @throws Exception when the chain cannot be built
   */
  @Bean
  SecurityFilterChain routes(HttpSecurity http, ResourceServer<?, ?> server) throws Exception {
    http.authorizeHttpRequests(requests ->
            requests
                .requestMatchers("/api/public")
                .permitAll()
                .requestMatchers("/api/write")
                .access(UdiboAuthorization.scope(server, "write"))
                .requestMatchers("/api/admin")
                .access(UdiboAuthorization.scope(server, "admin"))
                .anyRequest()
                .authenticated())
        // A bearer-token API keeps no cookies, so there is no session for CSRF to ride.
        .csrf(csrf -> csrf.disable())
        .with(new UdiboResourceServerConfigurer(), Customizer.withDefaults());
    return http.build();
  }

  /**
   * Starts the service.
   *
   * @param config the settings
   * @param args Spring Boot arguments
   * @return the running context
   */
  public static ConfigurableApplicationContext start(ApiServiceConfig config, String... args) {
    SpringApplication app = new SpringApplication(ApiService.class);
    app.setDefaultProperties(
        Map.of(
            "server.address", config.host(),
            "server.port", Integer.toString(config.port()),
            "spring.main.banner-mode", "off"));
    app.addInitializers(
        context -> context.getBeanFactory().registerSingleton("apiServiceConfig", config));
    return app.run(args);
  }

  /**
   * Runs the service with settings from the environment.
   *
   * @param args Spring Boot arguments
   */
  public static void main(String[] args) {
    start(ApiServiceConfig.fromEnv(System::getenv), args);
  }
}
