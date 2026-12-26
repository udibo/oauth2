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
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public final class MemoryTokenStore<TClient extends Client, TUser extends User>
    implements AuthorizationCodeTokenStore<TClient, TUser>,
        DeviceCodeTokenStore<TClient, TUser>,
        RefreshTokenStore<TClient, TUser> {
  /** A refresh token record, live or a tombstone. */
  private static final class RefreshEntry<TClient extends Client, TUser extends User> {
    RefreshToken<TClient, TUser> record;
    boolean live;

    RefreshEntry(RefreshToken<TClient, TUser> record, boolean live) {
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
  private final Map<String, Token<TClient, TUser>> accessTokens = new HashMap<>();
  private final Map<String, RefreshEntry<TClient, TUser>> refreshTokens = new HashMap<>();
  private final Set<String> revokedFamilies = new HashSet<>();
  private final Map<String, List<Issued>> byCode = new HashMap<>();
  private final AuthorizationCodeService<TClient, TUser> codes;
  private final @Nullable DeviceAuthorizationService<TClient, TUser> devices;
  private final Clock clock;

  private MemoryTokenStore(
      AuthorizationCodeService<TClient, TUser> codes,
      @Nullable DeviceAuthorizationService<TClient, TUser> devices,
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
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the store
   */
  public static <TClient extends Client, TUser extends User>
      MemoryTokenStore<TClient, TUser> create(
          AuthorizationCodeService<TClient, TUser> codes, Clock clock) {
    return new MemoryTokenStore<>(codes, null, clock);
  }

  /**
   * Creates an empty store that also redeems device codes.
   *
   * @param codes the code service {@link #exchangeCode} claims codes from
   * @param devices the device authorization service {@link #exchangeDeviceCode} claims from
   * @param clock the clock rotation times and refresh expiry read
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the store
   */
  public static <TClient extends Client, TUser extends User>
      MemoryTokenStore<TClient, TUser> create(
          AuthorizationCodeService<TClient, TUser> codes,
          DeviceAuthorizationService<TClient, TUser> devices,
          Clock clock) {
    return new MemoryTokenStore<>(codes, devices, clock);
  }

  @Override
  public @Nullable Token<TClient, TUser> getToken(String accessToken) {
    synchronized (lock) {
      Token<TClient, TUser> token = accessTokens.get(accessToken);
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
  private boolean exchangedFromLive(Token<TClient, TUser> token) {
    String parent = token.exchangedFrom();
    int steps = 0;
    while (parent != null) {
      Token<TClient, TUser> found = byHash(parent);
      if (found == null || ++steps > accessTokens.size()) {
        return false;
      }
      parent = found.exchangedFrom();
    }
    return true;
  }

  private @Nullable Token<TClient, TUser> byHash(String hash) {
    for (Map.Entry<String, Token<TClient, TUser>> entry : accessTokens.entrySet()) {
      if (Crypto.sha256Hex(entry.getKey()).equals(hash)) {
        return entry.getValue();
      }
    }
    return null;
  }

  @Override
  public @Nullable RefreshToken<TClient, TUser> getRefreshToken(String refreshToken) {
    synchronized (lock) {
      RefreshEntry<TClient, TUser> entry = refreshTokens.get(refreshToken);
      return entry != null && entry.live ? entry.record : null;
    }
  }

  @Override
  public @Nullable RefreshToken<TClient, TUser> getRevokedRefreshToken(String refreshToken) {
    synchronized (lock) {
      RefreshEntry<TClient, TUser> entry = refreshTokens.get(refreshToken);
      return entry != null && !entry.live ? entry.record : null;
    }
  }

  @Override
  public Token<TClient, TUser> save(Token<TClient, TUser> token) {
    synchronized (lock) {
      commit(prepareAccess(token, null, null));
      return token;
    }
  }

  @Override
  public RefreshToken<TClient, TUser> saveRefreshToken(RefreshToken<TClient, TUser> token) {
    synchronized (lock) {
      commit(prepareRefresh(token));
      return token;
    }
  }

  /** A token ready to store: every value read from it, so committing it cannot fail. */
  private record Prepared<TClient extends Client, TUser extends User>(
      Token<TClient, TUser> token,
      String accessToken,
      @Nullable String code,
      @Nullable Issued issued,
      @Nullable RefreshToken<TClient, TUser> refresh,
      @Nullable String refreshToken) {}

  private Prepared<TClient, TUser> prepareAccess(
      Token<TClient, TUser> token, @Nullable String refreshToken, @Nullable String familyId) {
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

  private Prepared<TClient, TUser> prepareRefresh(RefreshToken<TClient, TUser> token) {
    String value = token.refreshToken().expose();
    Prepared<TClient, TUser> access = prepareAccess(token.token(), value, token.familyId());
    return new Prepared<>(
        access.token(), access.accessToken(), access.code(), access.issued(), token, value);
  }

  private void commit(Prepared<TClient, TUser> prepared) {
    RefreshToken<TClient, TUser> refresh = prepared.refresh();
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
    for (RefreshEntry<TClient, TUser> entry : refreshTokens.values()) {
      if (entry.live && value.equals(entry.record.token().accessToken().expose())) {
        entry.live = false;
      }
    }
    return true;
  }

  /** Ends a live refresh token and its access token; {@code rotatedAt} stamps a rotation. */
  private boolean endRefresh(String value, @Nullable Instant rotatedAt) {
    RefreshEntry<TClient, TUser> entry = refreshTokens.get(value);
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
    for (Map.Entry<String, RefreshEntry<TClient, TUser>> e : refreshTokens.entrySet()) {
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
      for (Map.Entry<String, RefreshEntry<TClient, TUser>> e : refreshTokens.entrySet()) {
        RefreshToken<TClient, TUser> record = e.getValue().record;
        TUser user = record.token().user();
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
  public CodeExchangeOutcome<TClient, TUser> exchangeDeviceCode(
      String deviceCode,
      DeviceAuthorization<TClient, TUser> authorization,
      IssuedToken<TClient, TUser> token)
      throws Exception {
    DeviceAuthorizationService<TClient, TUser> paired = devices;
    if (paired == null) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.SERVER_ERROR,
          "MemoryTokenStore needs a DeviceAuthorizationService to exchange device codes");
    }
    synchronized (lock) {
      // Read everything the record keeps before the claim, so a token that cannot be stored
      // leaves the authorization claimable.
      Objects.requireNonNull(token.token().client().id(), "client id");
      Prepared<TClient, TUser> prepared =
          switch (token) {
            case IssuedToken.Access<TClient, TUser> access ->
                prepareAccess(access.token(), null, null);
            case IssuedToken.WithRefresh<TClient, TUser> refresh ->
                prepareRefresh(refresh.refresh());
          };
      if (!paired.revoke(new DeviceAuthorizationKey.DeviceCode(Secret.of(deviceCode)))) {
        return new CodeExchangeOutcome.Claimed<>();
      }
      commit(prepared);
      return new CodeExchangeOutcome.Exchanged<>(token);
    }
  }

  @Override
  public CodeExchangeOutcome<TClient, TUser> exchangeCode(
      String code,
      AuthorizationCode<TClient, TUser> authorizationCode,
      IssuedToken<TClient, TUser> token)
      throws Exception {
    synchronized (lock) {
      // The claim and the saved token are keyed on the presented code, whatever the token says.
      Secret presented = Secret.of(code);
      IssuedToken<TClient, TUser> keyed =
          switch (token) {
            case IssuedToken.Access<TClient, TUser> access ->
                new IssuedToken.Access<>(access.token().toBuilder().code(presented).build());
            case IssuedToken.WithRefresh<TClient, TUser> refresh ->
                new IssuedToken.WithRefresh<>(
                    refresh
                        .refresh()
                        .withToken(refresh.refresh().token().toBuilder().code(presented).build()));
          };
      Prepared<TClient, TUser> prepared =
          switch (keyed) {
            case IssuedToken.Access<TClient, TUser> access ->
                prepareAccess(access.token(), null, null);
            case IssuedToken.WithRefresh<TClient, TUser> refresh ->
                prepareRefresh(refresh.refresh());
          };
      if (!codes.revoke(code)) {
        return new CodeExchangeOutcome.Claimed<>();
      }
      commit(prepared);
      return new CodeExchangeOutcome.Exchanged<>(keyed);
    }
  }

  @Override
  public boolean revokeCode(
      String code, @Nullable TClient client, @Nullable String codeVerifierHash) {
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
  public @Nullable RefreshToken<TClient, TUser> rotate(
      RefreshToken<TClient, TUser> current, RefreshToken<TClient, TUser> next) {
    synchronized (lock) {
      String currentValue = current.refreshToken().expose();
      RefreshEntry<TClient, TUser> entry = refreshTokens.get(currentValue);
      String family = entry == null ? null : entry.record.familyId();
      String nextFamily = next.familyId();
      if (entry == null
          || !entry.live
          || (family != null && revokedFamilies.contains(family))
          || (nextFamily != null && revokedFamilies.contains(nextFamily))) {
        return null;
      }
      Prepared<TClient, TUser> prepared = prepareRefresh(next);
      endRefresh(currentValue, clock.instant());
      commit(prepared);
      return next;
    }
  }

  @Override
  public boolean hasLiveRefreshToken(String familyId) {
    synchronized (lock) {
      Instant now = clock.instant();
      for (RefreshEntry<TClient, TUser> entry : refreshTokens.values()) {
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
  public boolean isWithinReplayGrace(RefreshToken<TClient, TUser> tombstone, Duration grace) {
    synchronized (lock) {
      RefreshEntry<TClient, TUser> entry = refreshTokens.get(tombstone.refreshToken().expose());
      if (entry == null || entry.live) {
        return false;
      }
      Instant rotatedAt = entry.record.rotatedAt();
      return rotatedAt != null && !clock.instant().isAfter(rotatedAt.plus(grace));
    }
  }
}
