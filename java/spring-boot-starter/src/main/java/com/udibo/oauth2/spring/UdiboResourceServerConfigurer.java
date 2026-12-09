package com.udibo.oauth2.spring;

import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.servlet.ErrorFormat;
import org.jspecify.annotations.Nullable;
import org.springframework.context.ApplicationContext;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.ExceptionHandlingConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;

/**
 * Adds the resource server to a Spring Security filter chain: {@code http.with(new
 * UdiboResourceServerConfigurer(), Customizer.withDefaults())}. It installs {@link
 * ResourceServerAuthenticationFilter}, the {@link OAuth2AuthenticationEntryPoint} and {@link
 * OAuth2AccessDeniedHandler}, and stateless sessions. The {@link ResourceServer} is the one given,
 * or the application context's.
 */
public final class UdiboResourceServerConfigurer
    extends AbstractHttpConfigurer<UdiboResourceServerConfigurer, HttpSecurity> {
  private @Nullable ResourceServer<?, ?> server;
  private ErrorFormat errorFormat = ErrorFormat.OAUTH2;
  private boolean formBodyTokens;

  /** Creates the configurer. */
  public UdiboResourceServerConfigurer() {}

  /**
   * Uses {@code server} instead of the application context's.
   *
   * @param server the resource server
   * @return this configurer
   */
  public UdiboResourceServerConfigurer resourceServer(ResourceServer<?, ?> server) {
    this.server = server;
    return this;
  }

  /**
   * How refusals are written: RFC 6749 JSON by default.
   *
   * @param format the format
   * @return this configurer
   */
  public UdiboResourceServerConfigurer errorFormat(ErrorFormat format) {
    this.errorFormat = format;
    return this;
  }

  /**
   * Also accepts an {@code access_token} in a form POST body; off by default.
   *
   * @param accept whether to accept them
   * @return this configurer
   */
  public UdiboResourceServerConfigurer formBodyTokens(boolean accept) {
    this.formBodyTokens = accept;
    return this;
  }

  @Override
  @SuppressWarnings("unchecked")
  public void init(HttpSecurity http) {
    ResourceServer<?, ?> chosen = resolve(http);
    ExceptionHandlingConfigurer<HttpSecurity> exceptions =
        http.getConfigurer(ExceptionHandlingConfigurer.class);
    if (exceptions != null) {
      exceptions
          .authenticationEntryPoint(new OAuth2AuthenticationEntryPoint(chosen, errorFormat))
          .accessDeniedHandler(new OAuth2AccessDeniedHandler(errorFormat));
    }
    org.springframework.security.config.annotation.web.configurers.SessionManagementConfigurer<
            HttpSecurity>
        sessions =
            http.getConfigurer(
                org.springframework.security.config.annotation.web.configurers
                    .SessionManagementConfigurer.class);
    if (sessions != null) {
      sessions.sessionCreationPolicy(SessionCreationPolicy.STATELESS);
    }
  }

  @Override
  public void configure(HttpSecurity http) {
    ResourceServerAuthenticationFilter filter =
        new ResourceServerAuthenticationFilter(resolve(http), errorFormat, formBodyTokens);
    http.addFilterBefore(postProcess(filter), AnonymousAuthenticationFilter.class);
  }

  private ResourceServer<?, ?> resolve(HttpSecurity http) {
    ResourceServer<?, ?> chosen = server;
    if (chosen == null) {
      ApplicationContext context = http.getSharedObject(ApplicationContext.class);
      if (context == null) {
        throw new IllegalStateException("no ResourceServer given and no application context");
      }
      chosen = context.getBean(ResourceServer.class);
      server = chosen;
    }
    return chosen;
  }
}
