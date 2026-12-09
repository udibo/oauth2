package com.udibo.oauth2.spring;

import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.ConsentHandler;
import com.udibo.oauth2.UserAuthenticator;
import com.udibo.oauth2.servlet.AuthorizationServerServlet;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.BeanIds;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Serves an application's {@link AuthorizationServer} through {@link AuthorizationServerServlet}
 * when the application declares the server and a {@link UserAuthenticator} (and, optionally, a
 * {@link ConsentHandler}). The endpoints are mapped at their default paths, or below {@code
 * udibo.oauth2.authorization-server.path}.
 *
 * <p>With Spring Security on the class path it also adds a filter chain for exactly those paths,
 * ordered before the application's chains, that lets every request through without CSRF tokens: the
 * endpoints authenticate clients themselves, and the {@code UserAuthenticator} decides who is
 * signed in at {@code /authorize}.
 */
@AutoConfiguration(
    after = UdiboResourceServerSecurityAutoConfiguration.class,
    beforeName = {
      "org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration",
      "org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration",
      "org.springframework.boot.security.autoconfigure.actuate.web.servlet.ManagementWebSecurityAutoConfiguration"
    })
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnBean({AuthorizationServer.class, UserAuthenticator.class})
@EnableConfigurationProperties(UdiboAuthorizationServerProperties.class)
public class UdiboAuthorizationServerAutoConfiguration {
  /** Created by Spring. */
  public UdiboAuthorizationServerAutoConfiguration() {}

  /**
   * The servlet, mapped to the endpoints' paths.
   *
   * @param server the application's server
   * @param authenticateUser the application's user authenticator
   * @param handleConsent the application's consent handler, when it has one
   * @param properties the settings
   * @return the registration
   */
  @Bean
  @ConditionalOnMissingBean(name = "udiboAuthorizationServerServlet")
  ServletRegistrationBean<AuthorizationServerServlet<?, ?, ?>> udiboAuthorizationServerServlet(
      AuthorizationServer<?, ?, ?> server,
      UserAuthenticator<?, ?> authenticateUser,
      ObjectProvider<ConsentHandler<?, ?>> handleConsent,
      UdiboAuthorizationServerProperties properties) {
    ServletRegistrationBean<AuthorizationServerServlet<?, ?, ?>> registration =
        new ServletRegistrationBean<>(
            servlet(server, authenticateUser, handleConsent.getIfAvailable()),
            properties.urlPatterns().toArray(String[]::new));
    registration.setName("udiboAuthorizationServer");
    return registration;
  }

  /**
   * The servlet for the application's beans, whose type arguments only the application knows.
   * Spring has already checked each bean's raw type; the server checks the services at run time.
   */
  @SuppressWarnings({"unchecked", "rawtypes"})
  private static AuthorizationServerServlet<?, ?, ?> servlet(
      AuthorizationServer<?, ?, ?> server,
      UserAuthenticator<?, ?> authenticateUser,
      @Nullable ConsentHandler<?, ?> handleConsent) {
    return new AuthorizationServerServlet(
        (AuthorizationServer) server,
        (UserAuthenticator) authenticateUser,
        (ConsentHandler) handleConsent);
  }

  /** The filter chain that lets the endpoints' requests through Spring Security. */
  @Configuration(proxyBeanMethods = false)
  @ConditionalOnClass(SecurityFilterChain.class)
  static class Security {
    /** Enables web security unless the application (or Spring Boot) already has. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnMissingBean(name = BeanIds.SPRING_SECURITY_FILTER_CHAIN)
    @EnableWebSecurity
    static class WebSecurity {}

    /**
     * Every request to an endpoint path passes; the endpoints authenticate it.
     *
     * @param http the builder
     * @param properties the settings
     * @return the chain
     * @throws Exception when the chain cannot be built
     */
    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE + 50)
    @ConditionalOnMissingBean(name = "udiboAuthorizationServerFilterChain")
    SecurityFilterChain udiboAuthorizationServerFilterChain(
        HttpSecurity http, UdiboAuthorizationServerProperties properties) throws Exception {
      http.securityMatcher(
              properties.urlPatterns().stream()
                  .map(p -> p.replace("/*", "/**"))
                  .toArray(String[]::new))
          .authorizeHttpRequests(requests -> requests.anyRequest().permitAll())
          .csrf(csrf -> csrf.disable())
          .requestCache(cache -> cache.disable());
      return http.build();
    }
  }
}
