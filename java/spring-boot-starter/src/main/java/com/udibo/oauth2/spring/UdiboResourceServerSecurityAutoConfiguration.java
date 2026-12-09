package com.udibo.oauth2.spring;

import com.udibo.oauth2.ResourceServer;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.BeanIds;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Spring Security for a servlet application with a {@link ResourceServer}: it enables web security
 * (as Spring Boot's own security auto-configuration does, which the starter does not require), so
 * an application can declare its own {@link SecurityFilterChain} from {@link HttpSecurity}, and,
 * when the application declares none, adds a default chain: every request needs a verified token,
 * sessions are stateless and refusals are written by the resource server. It runs after {@link
 * UdiboResourceServerAutoConfiguration}, so it sees the {@link ResourceServer} bean, and before
 * Spring Boot's own security auto-configuration, so Boot's form-login default and generated user
 * step aside.
 */
@AutoConfiguration(
    after = UdiboResourceServerAutoConfiguration.class,
    beforeName = {
      "org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration",
      "org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration",
      "org.springframework.boot.security.autoconfigure.actuate.web.servlet.ManagementWebSecurityAutoConfiguration"
    })
@ConditionalOnClass(SecurityFilterChain.class)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnBean(ResourceServer.class)
public class UdiboResourceServerSecurityAutoConfiguration {
  /** Created by Spring. */
  public UdiboResourceServerSecurityAutoConfiguration() {}

  /** Enables web security unless the application (or Spring Boot) already has. */
  @Configuration(proxyBeanMethods = false)
  @ConditionalOnMissingBean(name = BeanIds.SPRING_SECURITY_FILTER_CHAIN)
  @EnableWebSecurity
  static class WebSecurity {}

  /**
   * Every request needs a verified token.
   *
   * @param http the builder
   * @param properties the settings
   * @return the chain
   * @throws Exception when the chain cannot be built
   */
  @Bean
  @ConditionalOnMissingBean(SecurityFilterChain.class)
  SecurityFilterChain udiboResourceServerFilterChain(
      HttpSecurity http, UdiboResourceServerProperties properties) throws Exception {
    http.authorizeHttpRequests(requests -> requests.anyRequest().authenticated())
        .csrf(csrf -> csrf.disable())
        .with(
            new UdiboResourceServerConfigurer().formBodyTokens(properties.isFormBodyTokens()),
            Customizer.withDefaults());
    return http.build();
  }
}
