package com.udibo.oauth2.spring;

import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.RequireConditions;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Token;
import java.util.function.Supplier;
import org.jspecify.annotations.Nullable;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;

/**
 * A Spring {@link AuthorizationManager} that checks a verified token against {@link
 * RequireConditions} through {@link ResourceServer#authorize}, so a refused request is answered the
 * way the resource server answers it: a missing scope is 403 {@code insufficient_scope} with its
 * challenge, anything else 403 {@code insufficient_permissions} naming the condition. Use it in
 * {@code authorizeHttpRequests}, for example {@code
 * .requestMatchers("/api/admin").access(UdiboAuthorization.scope(server, "admin"))}. A request
 * without an {@link OAuth2TokenAuthentication} is refused.
 *
 * @param <T> the object being secured
 */
public final class UdiboAuthorization<T> implements AuthorizationManager<T> {
  private final ResourceServer<?, ?> server;
  private final RequireConditions conditions;

  private UdiboAuthorization(ResourceServer<?, ?> server, RequireConditions conditions) {
    this.server = server;
    this.conditions = conditions;
  }

  /**
   * Requires every condition.
   *
   * @param server the resource server whose challenge a refusal carries
   * @param conditions the conditions
   * @param <T> the object being secured
   * @return the manager
   */
  public static <T> UdiboAuthorization<T> require(
      ResourceServer<?, ?> server, RequireConditions conditions) {
    return new UdiboAuthorization<>(server, conditions);
  }

  /**
   * Requires every scope token of {@code scope}, a space-separated scope string.
   *
   * @param server the resource server whose challenge a refusal carries
   * @param scope the required scope
   * @param <T> the object being secured
   * @return the manager
   */
  public static <T> UdiboAuthorization<T> scope(ResourceServer<?, ?> server, String scope) {
    return require(server, RequireConditions.builder().scope(Scope.parse(scope)).build());
  }

  @Override
  @SuppressWarnings({"unchecked", "rawtypes"})
  public AuthorizationResult authorize(
      Supplier<? extends @Nullable Authentication> authentication, T object) {
    if (!(authentication.get() instanceof OAuth2TokenAuthentication verified)) {
      return new AuthorizationDecision(false);
    }
    try {
      ((ResourceServer) server).authorize((Token) verified.token(), conditions);
      return new AuthorizationDecision(true);
    } catch (OAuth2Exception refusal) {
      return new Refused(refusal);
    }
  }

  /** A refusal that carries the resource server's answer, for {@link OAuth2AccessDeniedHandler}. */
  public static final class Refused extends AuthorizationDecision {
    private static final long serialVersionUID = 1L;

    /** The resource server's refusal. */
    private final transient OAuth2Exception refusal;

    Refused(OAuth2Exception refusal) {
      super(false);
      this.refusal = refusal;
    }

    /**
     * The resource server's refusal.
     *
     * @return the refusal
     */
    public OAuth2Exception refusal() {
      return refusal;
    }
  }
}
