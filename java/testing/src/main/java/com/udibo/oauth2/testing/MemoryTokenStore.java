package com.udibo.oauth2.testing;

import com.udibo.oauth2.AuthorizationCode;
import com.udibo.oauth2.AuthorizationCodeService;
import com.udibo.oauth2.AuthorizationCodeTokenStore;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.CodeExchangeOutcome;
import com.udibo.oauth2.DeviceAuthorization;
import com.udibo.oauth2.DeviceAuthorizationKey;
import com.udibo.oauth2.DeviceAuthorizationService;
import com.udibo.oauth2.DeviceCodeTokenStore;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.IssuedToken;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.RefreshTokenStore;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenTypeHint;
import com.udibo.oauth2.User;
import com.udibo.oauth2.crypto.Crypto;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * An in-memory token store for the authorization code, device code and refresh grants. Every
 * operation runs under one lock, so claims, rotations and revocations are linearizable. Values are
 * kept as given, not as digests. A token exchanged from another (its {@code exchangedFrom}) reads
 * as revoked once any token up its chain is gone. For tests and examples only.
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public final class MemoryTokenStore<C extends Client, U extends User>
    implements AuthorizationCodeTokenStore<C, U>,
        DeviceCodeTokenStore<C, U>,
        RefreshTokenStore<C, U> {
  /** A refresh token record, live or a tombstone. */
  private static final class RefreshEntry<C extends Client, U extends User> {
    RefreshToken<C, U> record;
    boolean live;

    RefreshEntry(RefreshToken<C, U> record, boolean live) {
      this.record = record;
      this.live = live;
    }
  }

  /** What was issued from one authorization code. */
  private record Issued(
      String accessToken,
      @Nullable String refreshToken,
      @Nullable String familyId,
      String clientId,
      @Nullable String codeVerifierHash) {}

  private final Object lock = new Object();
  private final Map<String, Token<C, U>> accessTokens = new HashMap<>();
  private final Map<String, RefreshEntry<C, U>> refreshTokens = new HashMap<>();
  private final Set<String> revokedFamilies = new HashSet<>();
  private final Map<String, List<Issued>> byCode = new HashMap<>();
  private final AuthorizationCodeService<C, U> codes;
  private final @Nullable DeviceAuthorizationService<C, U> devices;
  private final Clock clock;

  private MemoryTokenStore(
      AuthorizationCodeService<C, U> codes,
      @Nullable DeviceAuthorizationService<C, U> devices,
      Clock clock) {
    this.codes = codes;
    this.devices = devices;
    this.clock = clock;
  }

  /**
   * Creates an empty store.
   *
   * @param codes the code service {@link #exchangeCode} claims codes from
   * @param clock the clock rotation times and refresh expiry read
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the store
   */
  public static <C extends Client, U extends User> MemoryTokenStore<C, U> create(
      AuthorizationCodeService<C, U> codes, Clock clock) {
    return new MemoryTokenStore<>(codes, null, clock);
  }

  /**
   * Creates an empty store that also redeems device codes.
   *
   * @param codes the code service {@link #exchangeCode} claims codes from
   * @param devices the device authorization service {@link #exchangeDeviceCode} claims from
   * @param clock the clock rotation times and refresh expiry read
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the store
   */
  public static <C extends Client, U extends User> MemoryTokenStore<C, U> create(
      AuthorizationCodeService<C, U> codes, DeviceAuthorizationService<C, U> devices, Clock clock) {
    return new MemoryTokenStore<>(codes, devices, clock);
  }

  @Override
  public @Nullable Token<C, U> getToken(String accessToken) {
    synchronized (lock) {
      Token<C, U> token = accessTokens.get(accessToken);
      if (token == null) {
        return null;
      }
      if (!exchangedFromLive(token)) {
        accessTokens.remove(accessToken);
        return null;
      }
      return token;
    }
  }

  // A token exchanged from another is live only while every token up its chain is.
  private boolean exchangedFromLive(Token<C, U> token) {
    String parent = token.exchangedFrom();
    int steps = 0;
    while (parent != null) {
      Token<C, U> found = byHash(parent);
      if (found == null || ++steps > accessTokens.size()) {
        return false;
      }
      parent = found.exchangedFrom();
    }
    return true;
  }

  private @Nullable Token<C, U> byHash(String hash) {
    for (Map.Entry<String, Token<C, U>> entry : accessTokens.entrySet()) {
      if (Crypto.sha256Hex(entry.getKey()).equals(hash)) {
        return entry.getValue();
      }
    }
    return null;
  }

  @Override
  public @Nullable RefreshToken<C, U> getRefreshToken(String refreshToken) {
    synchronized (lock) {
      RefreshEntry<C, U> entry = refreshTokens.get(refreshToken);
      return entry != null && entry.live ? entry.record : null;
    }
  }

  @Override
  public @Nullable RefreshToken<C, U> getRevokedRefreshToken(String refreshToken) {
    synchronized (lock) {
      RefreshEntry<C, U> entry = refreshTokens.get(refreshToken);
      return entry != null && !entry.live ? entry.record : null;
    }
  }

  @Override
  public Token<C, U> save(Token<C, U> token) {
    synchronized (lock) {
      putAccess(token, null, null);
      return token;
    }
  }

  @Override
  public RefreshToken<C, U> saveRefreshToken(RefreshToken<C, U> token) {
    synchronized (lock) {
      putRefresh(token);
      return token;
    }
  }

  /** A token ready to store: every value read from it, so committing it cannot fail. */
  private record Prepared<C extends Client, U extends User>(
      Token<C, U> token,
      String accessToken,
      @Nullable String code,
      @Nullable Issued issued,
      @Nullable RefreshToken<C, U> refresh,
      @Nullable String refreshToken) {}

  private Prepared<C, U> prepareAccess(
      Token<C, U> token, @Nullable String refreshToken, @Nullable String familyId) {
    String value = token.accessToken().expose();
    Secret code = token.code();
    Issued issued =
        code == null
            ? null
            : new Issued(
                value, refreshToken, familyId, token.client().id(), token.codeVerifierHash());
    return new Prepared<>(
        token, value, code == null ? null : code.expose(), issued, null, refreshToken);
  }

  private Prepared<C, U> prepareRefresh(RefreshToken<C, U> token) {
    String value = token.refreshToken().expose();
    Prepared<C, U> access = prepareAccess(token.token(), value, token.familyId());
    return new Prepared<>(
        access.token(), access.accessToken(), access.code(), access.issued(), token, value);
  }

  private void commit(Prepared<C, U> prepared) {
    RefreshToken<C, U> refresh = prepared.refresh();
    String refreshValue = prepared.refreshToken();
    if (refresh != null && refreshValue != null) {
      String family = refresh.familyId();
      boolean live = family == null || !revokedFamilies.contains(family);
      refreshTokens.put(refreshValue, new RefreshEntry<>(refresh, live));
      if (!live) {
        return;
      }
    }
    accessTokens.put(prepared.accessToken(), prepared.token());
    Issued issued = prepared.issued();
    String code = prepared.code();
    if (issued != null && code != null) {
      byCode.computeIfAbsent(code, k -> new ArrayList<>()).add(issued);
    }
  }

  private void putAccess(
      Token<C, U> token, @Nullable String refreshToken, @Nullable String familyId) {
    commit(prepareAccess(token, refreshToken, familyId));
  }

  private void putRefresh(RefreshToken<C, U> token) {
    commit(prepareRefresh(token));
  }

  @Override
  public boolean revoke(String value, TokenTypeHint tokenType) {
    synchronized (lock) {
      return switch (tokenType) {
        case ACCESS_TOKEN -> endAccess(value);
        case REFRESH_TOKEN -> endRefresh(value, null);
      };
    }
  }

  /** Ends a live access token and the refresh token issued with it, as the other ports do. */
  private boolean endAccess(String value) {
    if (accessTokens.remove(value) == null) {
      return false;
    }
    for (RefreshEntry<C, U> entry : refreshTokens.values()) {
      if (entry.live && value.equals(entry.record.token().accessToken().expose())) {
        entry.live = false;
      }
    }
    return true;
  }

  /** Ends a live refresh token and its access token; {@code rotatedAt} stamps a rotation. */
  private boolean endRefresh(String value, @Nullable Instant rotatedAt) {
    RefreshEntry<C, U> entry = refreshTokens.get(value);
    if (entry == null || !entry.live) {
      return false;
    }
    entry.live = false;
    if (rotatedAt != null) {
      entry.record = entry.record.withRotatedAt(rotatedAt);
    }
    accessTokens.remove(entry.record.token().accessToken().expose());
    return true;
  }

  @Override
  public boolean revokeFamily(String familyId) {
    synchronized (lock) {
      return endFamily(familyId);
    }
  }

  private boolean endFamily(String familyId) {
    revokedFamilies.add(familyId);
    boolean removed = false;
    for (Map.Entry<String, RefreshEntry<C, U>> e : refreshTokens.entrySet()) {
      if (familyId.equals(e.getValue().record.familyId())) {
        removed |= endRefresh(e.getKey(), null);
      }
    }
    return removed;
  }

  @Override
  public boolean revokeByUser(String userId) {
    synchronized (lock) {
      boolean removed = false;
      for (Map.Entry<String, RefreshEntry<C, U>> e : refreshTokens.entrySet()) {
        RefreshToken<C, U> record = e.getValue().record;
        U user = record.token().user();
        if (user != null && userId.equals(user.id())) {
          String family = record.familyId();
          if (family != null) {
            revokedFamilies.add(family);
          }
          removed |= endRefresh(e.getKey(), null);
        }
      }
      removed |=
          accessTokens
              .values()
              .removeIf(
                  t -> t.user() != null && userId.equals(Objects.requireNonNull(t.user()).id()));
      return removed;
    }
  }

  /**
   * Claims the approved authorization for {@code deviceCode} from the paired device authorization
   * service and saves the token issued from it in one step, or does neither.
   *
   * @throws OAuth2Exception {@code server_error} when the store was created without a device
   *     authorization service
   */
  @Override
  public CodeExchangeOutcome<C, U> exchangeDeviceCode(
      String deviceCode, DeviceAuthorization<C, U> authorization, IssuedToken<C, U> token)
      throws Exception {
    DeviceAuthorizationService<C, U> paired = devices;
    if (paired == null) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.SERVER_ERROR,
          "MemoryTokenStore needs a DeviceAuthorizationService to exchange device codes");
    }
    synchronized (lock) {
      // Read everything the record keeps before the claim, so a token that cannot be stored
      // leaves the authorization claimable.
      Objects.requireNonNull(token.token().client().id(), "client id");
      Prepared<C, U> prepared =
          switch (token) {
            case IssuedToken.Access<C, U> access -> prepareAccess(access.token(), null, null);
            case IssuedToken.WithRefresh<C, U> refresh -> prepareRefresh(refresh.refresh());
          };
      if (!paired.revoke(new DeviceAuthorizationKey.DeviceCode(Secret.of(deviceCode)))) {
        return new CodeExchangeOutcome.Claimed<>();
      }
      commit(prepared);
      return new CodeExchangeOutcome.Exchanged<>(token);
    }
  }

  @Override
  public CodeExchangeOutcome<C, U> exchangeCode(
      String code, AuthorizationCode<C, U> authorizationCode, IssuedToken<C, U> token)
      throws Exception {
    synchronized (lock) {
      // The claim and the saved token are keyed on the presented code, whatever the token says.
      Secret presented = Secret.of(code);
      IssuedToken<C, U> keyed =
          switch (token) {
            case IssuedToken.Access<C, U> access ->
                new IssuedToken.Access<>(access.token().toBuilder().code(presented).build());
            case IssuedToken.WithRefresh<C, U> refresh ->
                new IssuedToken.WithRefresh<>(
                    refresh
                        .refresh()
                        .withToken(refresh.refresh().token().toBuilder().code(presented).build()));
          };
      Prepared<C, U> prepared =
          switch (keyed) {
            case IssuedToken.Access<C, U> access -> prepareAccess(access.token(), null, null);
            case IssuedToken.WithRefresh<C, U> refresh -> prepareRefresh(refresh.refresh());
          };
      if (!codes.revoke(code)) {
        return new CodeExchangeOutcome.Claimed<>();
      }
      commit(prepared);
      return new CodeExchangeOutcome.Exchanged<>(keyed);
    }
  }

  @Override
  public boolean revokeCode(String code, @Nullable C client, @Nullable String codeVerifierHash) {
    synchronized (lock) {
      List<Issued> issued = byCode.get(code);
      if (issued == null || issued.isEmpty()) {
        return false;
      }
      for (Issued i : issued) {
        if (client != null && !client.id().equals(i.clientId())) {
          return false;
        }
        if (codeVerifierHash != null && !codeVerifierHash.equals(i.codeVerifierHash())) {
          return false;
        }
      }
      for (Issued i : issued) {
        accessTokens.remove(i.accessToken());
        String refresh = i.refreshToken();
        if (refresh != null) {
          endRefresh(refresh, null);
        }
        String family = i.familyId();
        if (family != null) {
          endFamily(family);
        }
      }
      byCode.remove(code);
      return true;
    }
  }

  @Override
  public @Nullable RefreshToken<C, U> rotate(RefreshToken<C, U> current, RefreshToken<C, U> next) {
    synchronized (lock) {
      String currentValue = current.refreshToken().expose();
      RefreshEntry<C, U> entry = refreshTokens.get(currentValue);
      String family = entry == null ? null : entry.record.familyId();
      String nextFamily = next.familyId();
      if (entry == null
          || !entry.live
          || (family != null && revokedFamilies.contains(family))
          || (nextFamily != null && revokedFamilies.contains(nextFamily))) {
        return null;
      }
      Prepared<C, U> prepared = prepareRefresh(next);
      endRefresh(currentValue, clock.instant());
      commit(prepared);
      return next;
    }
  }

  @Override
  public boolean hasLiveRefreshToken(String familyId) {
    synchronized (lock) {
      Instant now = clock.instant();
      for (RefreshEntry<C, U> entry : refreshTokens.values()) {
        Instant expiresAt = entry.record.refreshTokenExpiresAt();
        if (entry.live
            && familyId.equals(entry.record.familyId())
            && (expiresAt == null || expiresAt.isAfter(now))) {
          return true;
        }
      }
      return false;
    }
  }

  @Override
  public boolean isWithinReplayGrace(RefreshToken<C, U> tombstone, Duration grace) {
    synchronized (lock) {
      RefreshEntry<C, U> entry = refreshTokens.get(tombstone.refreshToken().expose());
      if (entry == null || entry.live) {
        return false;
      }
      Instant rotatedAt = entry.record.rotatedAt();
      return rotatedAt != null && !clock.instant().isAfter(rotatedAt.plus(grace));
    }
  }
}
