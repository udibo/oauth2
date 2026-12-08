package com.udibo.oauth2.spring;

import com.udibo.oauth2.ResourceServer;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;

/**
 * The default security chain for a servlet application that declares none: every request needs a
 * verified token, sessions are stateless and refusals are written by the resource server. It runs
 * after {@link UdiboResourceServerAutoConfiguration}, so it sees the {@link ResourceServer} bean,
 * and before Spring Boot's own security auto-configuration, so Boot's form-login default and
 * generated user step aside.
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
@ConditionalOnMissingBean(SecurityFilterChain.class)
@EnableWebSecurity
public class UdiboResourceServerSecurityAutoConfiguration {
  /** Created by Spring. */
  public UdiboResourceServerSecurityAutoConfiguration() {}

  /**
   * Every request needs a verified token.
   *
   * @param http the builder
   * @param properties the settings
   * @return the chain
   * @throws Exception when the chain cannot be built
   */
  @Bean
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
