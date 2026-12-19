package com.udibo.oauth2.conformance;

import com.udibo.oauth2.identity.FinishPasskeyAuthentication;
import com.udibo.oauth2.identity.IdentityEventHook;
import com.udibo.oauth2.identity.Passkey;
import com.udibo.oauth2.identity.PasskeyAddResult;
import com.udibo.oauth2.identity.PasskeyAlgorithm;
import com.udibo.oauth2.identity.PasskeyAuthenticationOptions;
import com.udibo.oauth2.identity.PasskeyAuthenticationResponse;
import com.udibo.oauth2.identity.PasskeyCeremony;
import com.udibo.oauth2.identity.PasskeyChallenge;
import com.udibo.oauth2.identity.PasskeyChallengeStore;
import com.udibo.oauth2.identity.PasskeyRegistration;
import com.udibo.oauth2.identity.PasskeyRegistrationOptions;
import com.udibo.oauth2.identity.PasskeyRegistrationResponse;
import com.udibo.oauth2.identity.PasskeyRelyingParty;
import com.udibo.oauth2.identity.PasskeyService;
import com.udibo.oauth2.identity.PasskeyStore;
import com.udibo.oauth2.identity.PasskeyUse;
import com.udibo.oauth2.identity.PasskeyUser;
import com.udibo.oauth2.identity.PasskeyUserVerification;
import com.udibo.oauth2.identity.PasskeyVerification;
import com.udibo.oauth2.identity.ProtectionMode;
import com.udibo.oauth2.identity.RateLimiter;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.testing.MemoryPasskeyChallengeStore;
import com.udibo.oauth2.testing.MemoryPasskeyStore;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * The {@code passkeys} setting and ops over fault-wrapped passkey and challenge stores. Exports
 * these ops call: {@code PasskeyService.startRegistration}, {@code
 * PasskeyService.finishRegistration}, {@code PasskeyService.startAuthentication}, {@code
 * PasskeyService.finishAuthentication}, {@code PasskeyService.listPasskeys}, {@code
 * PasskeyService.renamePasskey}, {@code PasskeyService.removePasskey}.
 */
final class IdentityHarnessPasskeys {
  private IdentityHarnessPasskeys() {}

  /** The {@code passkeys} keys {@code configure} takes. */
  static final Set<String> CONFIG_KEYS =
      Set.of(
          "rp_id",
          "rp_name",
          "origins",
          "top_origins",
          "related_origins",
          "user_verification",
          "max_passkeys_per_user",
          "challenge_ttl_ms",
          "algorithms",
          "rate_limit",
          "log_only");

  /** One relying party and the service over it. */
  record PasskeysState(PasskeyService service, PasskeyRelyingParty relyingParty) {}

  /**
   * Builds the {@code passkeys} setting.
   *
   * @param config the setting
   * @param clock the harness clock
   * @param hit the fault points
   * @param onEvent where events go
   * @param limiter the configured {@code rate_limit}, if any
   * @return the service and relying party
   */
  static PasskeysState build(
      Map<String, @Nullable Object> config,
      Clock clock,
      IdentityHarnessUsers.Hit hit,
      IdentityEventHook onEvent,
      @Nullable RateLimiter limiter) {
    PasskeyRelyingParty relyingParty =
        new PasskeyRelyingParty(
            configText(config, "rp_id"),
            configText(config, "rp_name"),
            texts(config, "origins"),
            texts(config, "top_origins"),
            texts(config, "related_origins"));
    PasskeyService.Builder builder =
        PasskeyService.builder(
                store(new MemoryPasskeyStore(), hit),
                challenges(new MemoryPasskeyChallengeStore(clock), hit))
            .clock(clock)
            .onEvent(onEvent);
    if (config.get("user_verification") instanceof String verification) {
      builder.userVerification(
          switch (verification) {
            case "preferred" -> PasskeyUserVerification.PREFERRED;
            case "required" -> PasskeyUserVerification.REQUIRED;
            default ->
                throw new IdentityHarness.BadConfig(
                    "unknown passkeys.user_verification " + verification);
          });
    }
    if (config.get("max_passkeys_per_user") instanceof Long max) {
      builder.maxPasskeysPerUser(Math.toIntExact(max));
    }
    if (config.get("challenge_ttl_ms") instanceof Long ttl) {
      builder.challengeTtl(Duration.ofMillis(ttl));
    }
    if (config.get("algorithms") != null) {
      List<PasskeyAlgorithm> algorithms = new ArrayList<>();
      for (String name : texts(config, "algorithms")) {
        algorithms.add(algorithm(name));
      }
      builder.algorithms(algorithms);
    }
    if (limiter != null) {
      builder.rateLimiter(limiter);
    }
    if (Boolean.TRUE.equals(config.get("log_only"))) {
      builder.protectionMode(ProtectionMode.LOG_ONLY);
    }
    return new PasskeysState(builder.build(), relyingParty);
  }

  private static PasskeyAlgorithm algorithm(String name) {
    for (PasskeyAlgorithm algorithm : PasskeyAlgorithm.values()) {
      if (algorithm.value().equals(name)) {
        return algorithm;
      }
    }
    throw new IdentityHarness.BadConfig("unknown passkey algorithm " + name);
  }

  private static String configText(Map<String, @Nullable Object> config, String key) {
    if (config.get(key) instanceof String value) {
      return value;
    }
    throw new IdentityHarness.BadConfig("passkeys." + key + " must be a string");
  }

  private static List<String> texts(Map<String, @Nullable Object> config, String key) {
    List<String> out = new ArrayList<>();
    if (config.get(key) instanceof List<?> values) {
      for (Object value : values) {
        if (!(value instanceof String text)) {
          throw new IdentityHarness.BadConfig("passkeys." + key + " must list strings");
        }
        out.add(text);
      }
    }
    return out;
  }

  private static PasskeysState state(IdentityHarness.State st) {
    PasskeysState passkeys = st.passkeys;
    if (passkeys == null) {
      throw new IdentityHarness.BadArgs("configure passkeys first");
    }
    return passkeys;
  }

  private static String text(Map<String, @Nullable Object> args, String key) {
    if (!(args.get(key) instanceof String value)) {
      throw new IdentityHarness.BadArgs(key + " must be a string");
    }
    return value;
  }

  private static @Nullable String nullableText(Map<String, @Nullable Object> args, String key) {
    return args.get(key) == null ? null : text(args, key);
  }

  private static String response(Map<String, @Nullable Object> args) {
    if (!(args.get("response") instanceof Map<?, ?> response)) {
      throw new IdentityHarness.BadArgs("response must be an object");
    }
    return Json.write(response);
  }

  private static @Nullable Object options(String json) {
    return Json.parse(json);
  }

  /** A passkey as scenarios read it: canonical names, times in epoch milliseconds, no key. */
  private static Map<String, @Nullable Object> passkeyJson(Passkey passkey) {
    Map<String, @Nullable Object> out = new LinkedHashMap<>();
    out.put("credential_id", passkey.credentialId());
    out.put("user_id", passkey.userId());
    out.put("rp_id", passkey.rpId());
    out.put("sign_count", passkey.signCount());
    out.put("transports", passkey.transports());
    out.put("aaguid", passkey.aaguid());
    out.put("multi_device", passkey.multiDevice());
    out.put("backed_up", passkey.backedUp());
    out.put("name", passkey.name());
    out.put("created_at_ms", IdentityHarness.ms(passkey.createdAt()));
    out.put("last_used_at_ms", passkey.lastUsedAt().map(IdentityHarness::ms).orElse(null));
    return out;
  }

  private static Map<String, @Nullable Object> ceremony(String ceremonyId, @Nullable Object opts) {
    Map<String, @Nullable Object> out = new LinkedHashMap<>();
    out.put("ceremony_id", ceremonyId);
    out.put("options", opts);
    return out;
  }

  private static Map<String, @Nullable Object> refused(String reason) {
    Map<String, @Nullable Object> out = new LinkedHashMap<>();
    out.put("status", "refused");
    out.put("reason", reason);
    return out;
  }

  /** Calls {@code PasskeyService.startRegistration}. */
  static @Nullable Object startRegistration(
      IdentityHarness.State st, Map<String, @Nullable Object> a) throws Exception {
    PasskeysState p = state(st);
    PasskeyUser user;
    try {
      user = new PasskeyUser(text(a, "user_id"), text(a, "name"), nullableText(a, "display_name"));
    } catch (IllegalArgumentException e) {
      throw new IdentityHarness.BadArgs(String.valueOf(e.getMessage()));
    }
    PasskeyCeremony<PasskeyRegistrationOptions> started =
        p.service().startRegistration(p.relyingParty(), user);
    return ceremony(started.ceremonyId(), options(started.options().toJson()));
  }

  /** Calls {@code PasskeyService.finishRegistration}. */
  static @Nullable Object finishRegistration(
      IdentityHarness.State st, Map<String, @Nullable Object> a) throws Exception {
    PasskeysState p = state(st);
    PasskeyRegistration result =
        p.service()
            .finishRegistration(
                p.relyingParty(),
                text(a, "ceremony_id"),
                text(a, "user_id"),
                PasskeyRegistrationResponse.fromJson(response(a)),
                nullableText(a, "name"));
    return switch (result) {
      case PasskeyRegistration.Registered registered -> {
        Map<String, @Nullable Object> out = new LinkedHashMap<>();
        out.put("status", "registered");
        out.put("passkey", passkeyJson(registered.passkey()));
        out.put("user_verified", registered.userVerified());
        yield out;
      }
      case PasskeyRegistration.Failed failed -> refused(failed.reason().value());
    };
  }

  /** Calls {@code PasskeyService.startAuthentication}. */
  static @Nullable Object startAuthentication(
      IdentityHarness.State st, Map<String, @Nullable Object> a) throws Exception {
    PasskeysState p = state(st);
    PasskeyCeremony<PasskeyAuthenticationOptions> started =
        p.service().startAuthentication(p.relyingParty(), nullableText(a, "user_id"));
    return ceremony(started.ceremonyId(), options(started.options().toJson()));
  }

  /** Calls {@code PasskeyService.finishAuthentication}. */
  static @Nullable Object finishAuthentication(
      IdentityHarness.State st, Map<String, @Nullable Object> a) throws Exception {
    PasskeysState p = state(st);
    String userId = nullableText(a, "user_id");
    PasskeyVerification result =
        p.service()
            .finishAuthentication(
                p.relyingParty(),
                text(a, "ceremony_id"),
                PasskeyAuthenticationResponse.fromJson(response(a)),
                userId == null
                    ? FinishPasskeyAuthentication.NONE
                    : FinishPasskeyAuthentication.forUser(userId));
    return switch (result) {
      case PasskeyVerification.Verified verified -> {
        Map<String, @Nullable Object> out = new LinkedHashMap<>();
        out.put("status", "verified");
        out.put("user_id", verified.userId());
        out.put("passkey", passkeyJson(verified.passkey()));
        out.put("user_verified", verified.userVerified());
        yield out;
      }
      case PasskeyVerification.Failed failed -> refused(failed.reason().value());
    };
  }

  /** Calls {@code PasskeyService.listPasskeys}. */
  static @Nullable Object listPasskeys(IdentityHarness.State st, Map<String, @Nullable Object> a)
      throws Exception {
    PasskeysState p = state(st);
    List<Map<String, @Nullable Object>> passkeys = new ArrayList<>();
    for (Passkey passkey : p.service().listPasskeys(text(a, "user_id"), p.relyingParty().id())) {
      passkeys.add(passkeyJson(passkey));
    }
    Map<String, @Nullable Object> out = new LinkedHashMap<>();
    out.put("passkeys", passkeys);
    return out;
  }

  /** Calls {@code PasskeyService.renamePasskey}. */
  static @Nullable Object renamePasskey(IdentityHarness.State st, Map<String, @Nullable Object> a)
      throws Exception {
    PasskeysState p = state(st);
    Map<String, @Nullable Object> out = new LinkedHashMap<>();
    out.put(
        "renamed",
        p.service().renamePasskey(text(a, "user_id"), text(a, "credential_id"), text(a, "name")));
    return out;
  }

  /** Calls {@code PasskeyService.removePasskey}. */
  static @Nullable Object removePasskey(IdentityHarness.State st, Map<String, @Nullable Object> a)
      throws Exception {
    PasskeysState p = state(st);
    Map<String, @Nullable Object> out = new LinkedHashMap<>();
    out.put("removed", p.service().removePasskey(text(a, "user_id"), text(a, "credential_id")));
    return out;
  }

  private static PasskeyStore store(PasskeyStore inner, IdentityHarnessUsers.Hit hit) {
    return new PasskeyStore() {
      @Override
      public List<Passkey> listPasskeys(String userId, @Nullable String rpId) throws Exception {
        hit.hit("passkey_store.list");
        return inner.listPasskeys(userId, rpId);
      }

      @Override
      public Optional<Passkey> findPasskey(String credentialId) throws Exception {
        hit.hit("passkey_store.find");
        return inner.findPasskey(credentialId);
      }

      @Override
      public PasskeyAddResult addPasskey(Passkey passkey, int limit) throws Exception {
        hit.hit("passkey_store.add");
        return inner.addPasskey(passkey, limit);
      }

      @Override
      public boolean recordUse(String credentialId, PasskeyUse use) throws Exception {
        hit.hit("passkey_store.record_use");
        return inner.recordUse(credentialId, use);
      }

      @Override
      public boolean renamePasskey(String userId, String credentialId, String name)
          throws Exception {
        hit.hit("passkey_store.rename");
        return inner.renamePasskey(userId, credentialId, name);
      }

      @Override
      public boolean removePasskey(String userId, String credentialId) throws Exception {
        hit.hit("passkey_store.remove");
        return inner.removePasskey(userId, credentialId);
      }
    };
  }

  private static PasskeyChallengeStore challenges(
      PasskeyChallengeStore inner, IdentityHarnessUsers.Hit hit) {
    return new PasskeyChallengeStore() {
      @Override
      public void put(String ceremonyId, PasskeyChallenge challenge) throws Exception {
        hit.hit("challenge_store.put");
        inner.put(ceremonyId, challenge);
      }

      @Override
      public Optional<PasskeyChallenge> take(String ceremonyId) throws Exception {
        hit.hit("challenge_store.take");
        return inner.take(ceremonyId);
      }
    };
  }
}
