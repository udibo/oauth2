package com.udibo.oauth2.spring;

import com.udibo.oauth2.DpopVerifier;
import com.udibo.oauth2.JwksTokenReader;
import com.udibo.oauth2.MemoryDpopReplayStore;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.TokenReader;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Auto-configures the resource server from {@link UdiboResourceServerProperties}: a {@link
 * JwksTokenReader} (with {@link TokenClient} and {@link TokenUser}) when {@code issuer} and {@code
 * audience} are set, a {@link ResourceServer} over the context's {@link TokenReader}, and, when the
 * servlet application declares no {@link SecurityFilterChain}, a stateless chain that requires
 * authentication for every request ({@link UdiboResourceServerSecurityAutoConfiguration}). Each
 * bean steps aside for one the application declares.
 */
@AutoConfiguration
@ConditionalOnClass(SecurityFilterChain.class)
@EnableConfigurationProperties(UdiboResourceServerProperties.class)
public class UdiboResourceServerAutoConfiguration {
  /** Creates the configuration. */
  public UdiboResourceServerAutoConfiguration() {}

  /**
   * The JWKS access token reader for the configured issuer and audience.
   *
   * @param properties the settings
   * @return the reader
   */
  @Bean
  @ConditionalOnMissingBean(TokenReader.class)
  @ConditionalOnProperty(
      prefix = "udibo.oauth2.resource-server",
      name = {"issuer", "audience"})
  public TokenReader<TokenClient, TokenUser> udiboTokenReader(
      UdiboResourceServerProperties properties) {
    JwksTokenReader.Builder<TokenClient, TokenUser> builder =
        JwksTokenReader.<TokenClient, TokenUser>builder(
                require(properties.getIssuer(), "issuer"),
                require(properties.getAudience(), "audience"))
            .client(UdiboResourceServerAutoConfiguration::client)
            .user(UdiboResourceServerAutoConfiguration::user);
    String jwksUri = properties.getJwksUri();
    if (jwksUri != null) {
      builder.jwksUri(jwksUri);
    }
    return builder.build();
  }

  /**
   * The resource server over the context's token reader.
   *
   * @param reader the token reader
   * @param properties the settings
   * @return the resource server
   */
  @Bean
  @ConditionalOnMissingBean(ResourceServer.class)
  @ConditionalOnBean(TokenReader.class)
  @SuppressWarnings({"rawtypes", "unchecked"})
  public ResourceServer<?, ?> udiboResourceServer(
      TokenReader reader, UdiboResourceServerProperties properties) {
    ResourceServer.Builder builder =
        ResourceServer.builder(reader).clockSkew(properties.getClockSkew());
    String scope = properties.getRequiredScope();
    if (scope != null && !scope.isBlank()) {
      builder.requiredScope(Scope.parse(scope));
    }
    String realm = properties.getRealm();
    if (realm != null) {
      builder.realm(realm);
    }
    UdiboResourceServerProperties.Dpop dpop = properties.getDpop();
    if (dpop.isEnabled()) {
      builder.dpop(DpopVerifier.builder().replayStore(MemoryDpopReplayStore.create()).build());
      String origin = dpop.getOrigin();
      if (origin != null) {
        builder.origin(origin);
      }
    }
    return (ResourceServer<?, ?>) builder.build();
  }

  static @Nullable TokenClient client(Map<String, ?> claims) {
    return claims.get("client_id") instanceof String id ? new TokenClient(id) : null;
  }

  static @Nullable TokenUser user(Map<String, ?> claims) {
    return claims.get("sub") instanceof String sub ? new TokenUser(sub) : null;
  }

  static String require(@Nullable String value, String name) {
    if (value == null || value.isBlank()) {
      throw new IllegalStateException("udibo.oauth2.resource-server." + name + " is required");
    }
    return value;
  }
}
