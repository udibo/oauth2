package com.udibo.oauth2.identity.external;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.identity.Fixtures;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.internal.Jwk;
import com.udibo.oauth2.internal.Jws;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class AppleProviderTest {
  private static final long NOW = 1_800_000_000L;
  private static final String CLIENT_ID = "com.example.web";
  private static final String REDIRECT_URI = "https://app.example/cb";

  static final class MovableClock extends Clock {
    Instant now = Instant.ofEpochSecond(NOW);

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }

  private final MovableClock clock = new MovableClock();

  private static KeyPair keyPair(String curve) throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec(curve));
    return generator.generateKeyPair();
  }

  private static String pem(byte[] der) {
    return "-----BEGIN PRIVATE KEY-----\n"
        + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(der)
        + "\n-----END PRIVATE KEY-----\n";
  }

  private AppleClientSecretOptions.Builder options(String pem) {
    return AppleClientSecretOptions.builder("TEAM123456", "KEY1234567", CLIENT_ID, Secret.of(pem))
        .clock(clock);
  }

  private static Map<String, Object> decode(String segment) {
    @SuppressWarnings("unchecked")
    Map<String, Object> map =
        (Map<String, Object>) (Map<?, ?>) Json.parseObject(Base64.getUrlDecoder().decode(segment));
    return map;
  }

  @Test
  void signsAClientSecret() throws Exception {
    KeyPair pair = keyPair("secp256r1");
    AppleClientSecretOptions options = options(pem(pair.getPrivate().getEncoded())).build();
    String jwt = AppleClientSecret.generate(options).expose();
    String[] parts = jwt.split("\\.", -1);
    assertEquals(Map.of("alg", "ES256", "typ", "JWT", "kid", "KEY1234567"), decode(parts[0]));
    Map<String, Object> claims = decode(parts[1]);
    assertEquals("TEAM123456", claims.get("iss"));
    assertEquals(CLIENT_ID, claims.get("sub"));
    assertEquals(AppleClientSecret.APPLE_AUDIENCE, claims.get("aud"));
    assertEquals(NOW, ((Number) claims.get("iat")).longValue());
    assertEquals(NOW + 180L * 24 * 3600, ((Number) claims.get("exp")).longValue());
    Signature verifier = Signature.getInstance("SHA256withECDSAinP1363Format");
    verifier.initVerify(pair.getPublic());
    verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
    assertTrue(verifier.verify(Base64.getUrlDecoder().decode(parts[2])));
    // A bare base64 body without armor and a padded short lifetime work too.
    String bare = Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded());
    String short_ =
        AppleClientSecret.generate(options(bare).expiresIn(Duration.ofSeconds(1)).build()).expose();
    assertEquals(NOW + 1, ((Number) decode(short_.split("\\.", -1)[1]).get("exp")).longValue());
    AppleClientSecret.generate(
        options(pem(pair.getPrivate().getEncoded())).expiresIn(AppleClientSecret.MAX_TTL).build());
    assertFalse(options.toString().contains("PRIVATE"));
    assertEquals("apple", options.providerId());
  }

  @Test
  void refusesBadKeyMaterial() throws Exception {
    String good = pem(keyPair("secp256r1").getPrivate().getEncoded());
    KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
    rsa.initialize(2048);
    Object[][] cases = {
      {AppleClientSecretOptions.builder(" ", "k", "c", Secret.of(good)), "team id is empty"},
      {AppleClientSecretOptions.builder("t", "", "c", Secret.of(good)), "key id is empty"},
      {AppleClientSecretOptions.builder("t", "k", "", Secret.of(good)), "client id (Services ID)"},
      {options(good).expiresIn(Duration.ZERO), "TTL must be"},
      {options(good).expiresIn(AppleClientSecret.MAX_TTL.plusSeconds(1)), "TTL must be"},
      {options(good).expiresIn(Duration.ofMillis(1500)), "got 1.5."},
      {options("-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----"), "is empty"},
      {options("!!!"), "not valid base64/PEM"},
      {options(pem(new byte[] {1, 2, 3})), "not a PKCS#8 EC private key"},
      {options(pem(rsa.generateKeyPair().getPrivate().getEncoded())), "not a PKCS#8 EC"},
      {options(pem(keyPair("secp384r1").getPrivate().getEncoded())), "not on the P-256 curve"},
    };
    for (Object[] c : cases) {
      AppleClientSecretOptions options =
          ((AppleClientSecretOptions.Builder) c[0]).providerId("apple-x").build();
      ExternalAuthException error =
          assertThrows(ExternalAuthException.class, () -> AppleClientSecret.generate(options));
      assertEquals(ExternalAuthErrorCode.CONFIGURATION, error.code());
      assertEquals("apple-x", error.provider());
      assertTrue(error.getMessage().contains((String) c[1]), error.getMessage());
    }
  }

  @Test
  void theFactoryCachesAndRenews() throws Exception {
    AppleClientSecretOptions options =
        options(pem(keyPair("secp256r1").getPrivate().getEncoded()))
            .expiresIn(Duration.ofHours(2))
            .build();
    AppleClientSecretFactory factory = AppleClientSecretFactory.create(options);
    Secret first = factory.clientSecret();
    clock.now = clock.now.plus(Duration.ofMinutes(59));
    assertSame(first, factory.clientSecret());
    clock.now = clock.now.plus(Duration.ofMinutes(1));
    Secret renewed = factory.clientSecret();
    assertNotEquals(first.expose(), renewed.expose());
    assertTrue(factory.toString().contains("renewBefore"));
    assertThrows(
        IllegalArgumentException.class,
        () -> AppleClientSecretFactory.create(options, Duration.ofSeconds(-1)));
    AppleClientSecretFactory broken =
        AppleClientSecretFactory.create(options(" ").build(), Duration.ZERO);
    assertThrows(ExternalAuthException.class, broken::clientSecret);
    assertThrows(ExternalAuthException.class, broken::clientSecret);
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> privateKey(String kid) {
    return (Map<String, Object>) ((Map<?, ?>) Fixtures.vector("jws.json").get("keys")).get(kid);
  }

  private static Map<String, Object> publicKey(String kid) {
    Map<String, Object> jwk = new LinkedHashMap<>(privateKey(kid));
    jwk.keySet().removeAll(List.of("d", "p", "q", "dp", "dq", "qi"));
    jwk.put("kid", kid);
    return jwk;
  }

  /** Apple's token endpoint and JWKS. */
  static final class FakeApple implements HttpTransport {
    final Map<String, @Nullable Object> claims = new LinkedHashMap<>();
    final Map<String, @Nullable Object> header = new LinkedHashMap<>();
    String signingKid = "rs256-a";
    @Nullable String tokenBody;
    int tokenStatus = 200;
    final List<HttpRequest> requests = new ArrayList<>();

    FakeApple() {
      claims.put("iss", "https://appleid.apple.com");
      claims.put("aud", CLIENT_ID);
      claims.put("sub", "001234.abc");
      claims.put("email", "x@privaterelay.appleid.com");
      claims.put("email_verified", "true");
      claims.put("is_private_email", "true");
      claims.put("nonce", "n-1");
      claims.put("iat", NOW);
      claims.put("exp", NOW + 600);
      header.put("alg", "RS256");
      header.put("kid", "rs256-a");
    }

    String idToken() {
      return Jws.sign(header, claims, Jwk.importPrivate(privateKey(signingKid)));
    }

    @Override
    public HttpResponse send(HttpRequest request, HttpLimits limits) {
      requests.add(request);
      HttpHeaders json = HttpHeaders.of("content-type", "application/json");
      return switch (request.uri().toString()) {
        case "https://appleid.apple.com/auth/keys" ->
            HttpResponse.of(
                200,
                json,
                Json.write(Map.of("keys", List.of(publicKey("rs256-a"), publicKey("es256-a")))));
        case "https://appleid.apple.com/auth/token" ->
            HttpResponse.of(
                tokenStatus,
                json,
                tokenBody != null
                    ? tokenBody
                    : "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"id_token\":\""
                        + idToken()
                        + "\"}");
        default -> HttpResponse.of(404, HttpHeaders.EMPTY, "");
      };
    }

    Map<String, String> form() {
      HttpRequest token =
          requests.stream().filter(r -> r.uri().getPath().equals("/auth/token")).findFirst().get();
      Map<String, String> form = new LinkedHashMap<>();
      ExternalShared.formDecode(new String(token.body(), StandardCharsets.UTF_8))
          .forEach(e -> form.put(e.getKey(), e.getValue()));
      return form;
    }
  }

  private AppleProvider provider(FakeApple apple) {
    return AppleProvider.builder(CLIENT_ID, () -> Secret.of("client-jwt"))
        .clock(clock)
        .transport(apple)
        .build();
  }

  private static ExternalProfileInput input(@Nullable String iss) {
    return new ExternalProfileInput(Secret.of("code-1"), REDIRECT_URI, null, "n-1", iss);
  }

  private ExternalAuthException refused(FakeApple apple, ExternalAuthErrorCode code) {
    ExternalAuthException error =
        assertThrows(ExternalAuthException.class, () -> provider(apple).fetchProfile(input(null)));
    assertEquals(code, error.code(), error.getMessage());
    return error;
  }

  @Test
  void buildsTheAuthorizationUrl() throws Exception {
    AppleProvider apple = provider(new FakeApple());
    assertEquals("apple", apple.id());
    assertEquals("Apple", apple.displayName());
    assertEquals(List.of("name", "email"), apple.defaultScopes());
    assertFalse(apple.usesPkce());
    assertTrue(apple.usesNonce());
    assertEquals(
        "https://appleid.apple.com/auth/authorize?response_type=code&client_id=com.example.web"
            + "&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=name+email&state=st&nonce=n-1"
            + "&response_mode=form_post",
        apple.buildAuthorizationUrl(
            new ExternalAuthorizationUrlInput(
                REDIRECT_URI, "st", null, "n-1", List.of("name", "email"), null)));
    String bare =
        apple.buildAuthorizationUrl(
            new ExternalAuthorizationUrlInput(REDIRECT_URI, "st", null, "", List.of(), null));
    assertFalse(bare.contains("response_mode"));
    assertFalse(bare.contains("nonce"));
    assertTrue(apple.toString().contains(CLIENT_ID));
    assertEquals(
        List.of("x"),
        AppleProvider.builder(CLIENT_ID, () -> Secret.of("s"))
            .scopes(List.of("x"))
            .build()
            .defaultScopes());
    assertThrows(
        IllegalArgumentException.class,
        () ->
            AppleProvider.builder(CLIENT_ID, () -> Secret.of("s"))
                .clockTolerance(Duration.ofSeconds(-1)));
  }

  @Test
  void signsIn() throws Exception {
    FakeApple apple = new FakeApple();
    ExternalProfile profile = provider(apple).fetchProfile(input("https://appleid.apple.com"));
    assertEquals("apple", profile.provider());
    assertEquals("001234.abc", profile.subject());
    assertEquals("x@privaterelay.appleid.com", profile.email());
    assertTrue(profile.emailVerified());
    assertNull(profile.name());
    assertEquals("true", profile.raw().get("is_private_email"));
    assertEquals(
        Map.of(
            "grant_type", "authorization_code",
            "code", "code-1",
            "redirect_uri", REDIRECT_URI,
            "client_id", CLIENT_ID,
            "client_secret", "client-jwt"),
        apple.form());
    apple.claims.put("email_verified", false);
    assertFalse(provider(apple).fetchProfile(input(null)).emailVerified());
  }

  @Test
  void signsInWithItsOwnClientSecret() throws Exception {
    FakeApple apple = new FakeApple();
    AppleProvider provider =
        AppleProvider.builder(
                options(pem(keyPair("secp256r1").getPrivate().getEncoded()))
                    .providerId("ignored")
                    .build())
            .transport(apple)
            .build();
    provider.fetchProfile(input(null));
    String secret = apple.form().get("client_secret");
    assertEquals(CLIENT_ID, decode(secret.split("\\.", -1)[1]).get("sub"));
    ExternalAuthException broken =
        assertThrows(
            ExternalAuthException.class,
            () ->
                AppleProvider.builder(options("").providerId("other").build())
                    .transport(new FakeApple())
                    .build()
                    .fetchProfile(input(null)));
    assertEquals("apple", broken.provider());
  }

  @Test
  void refusals() throws Exception {
    assertEquals(
        ExternalAuthErrorCode.INVALID_CALLBACK,
        assertThrows(
                ExternalAuthException.class,
                () -> provider(new FakeApple()).fetchProfile(input("https://evil.example")))
            .code());

    FakeApple noIdToken = new FakeApple();
    noIdToken.tokenBody = "{\"access_token\":\"at\"}";
    assertTrue(
        refused(noIdToken, ExternalAuthErrorCode.PROVIDER_ERROR)
            .getMessage()
            .contains("\"missing id_token\". Ensure the sign-in requested"));
    String[][] hints = {
      {"invalid_client", "client-secret JWT is wrong"},
      {"invalid_grant", "Apple rejected the code"},
      {"other", "Generate and validate tokens"},
    };
    for (String[] hint : hints) {
      FakeApple failing = new FakeApple();
      failing.tokenStatus = 400;
      failing.tokenBody = "{\"error\":\"" + hint[0] + "\"}";
      assertTrue(
          refused(failing, ExternalAuthErrorCode.PROVIDER_ERROR).getMessage().contains(hint[1]));
    }

    FakeApple noKid = new FakeApple();
    noKid.header.remove("kid");
    assertTrue(
        refused(noKid, ExternalAuthErrorCode.PROVIDER_ERROR).getMessage().contains("no \"kid\""));
    FakeApple emptyKid = new FakeApple();
    emptyKid.header.put("kid", "");
    refused(emptyKid, ExternalAuthErrorCode.PROVIDER_ERROR);
    FakeApple es256 = new FakeApple();
    es256.signingKid = "es256-a";
    es256.header.put("alg", "ES256");
    es256.header.put("kid", "es256-a");
    assertTrue(
        refused(es256, ExternalAuthErrorCode.PROVIDER_ERROR)
            .getMessage()
            .contains("which is not one of RS256"));
    FakeApple nonce = new FakeApple();
    nonce.claims.put("nonce", "other");
    refused(nonce, ExternalAuthErrorCode.NONCE_MISMATCH);
    FakeApple audience = new FakeApple();
    audience.claims.put("aud", "other");
    refused(audience, ExternalAuthErrorCode.PROVIDER_ERROR);
    FakeApple noSub = new FakeApple();
    noSub.claims.remove("sub");
    assertTrue(
        refused(noSub, ExternalAuthErrorCode.PROVIDER_ERROR)
            .getMessage()
            .contains("missing the required \"sub\""));
    FakeApple expired = new FakeApple();
    expired.claims.put("exp", NOW - 10);
    assertEquals(
        "001234.abc",
        AppleProvider.builder(CLIENT_ID, () -> Secret.of("s"))
            .clock(clock)
            .transport(expired)
            .build()
            .fetchProfile(input(null))
            .subject());
    ExternalAuthException strict =
        assertThrows(
            ExternalAuthException.class,
            () ->
                AppleProvider.builder(CLIENT_ID, () -> Secret.of("s"))
                    .clock(clock)
                    .clockTolerance(Duration.ZERO)
                    .transport(expired)
                    .build()
                    .fetchProfile(input(null)));
    assertTrue(strict.getMessage().contains("expired"));
  }

  @Test
  void stripsPemArmor() {
    assertEquals(
        "abc\ndef\n",
        AppleClientSecret.stripPemArmor(
            "-----BEGIN PRIVATE KEY-----abc\ndef\n-----END PRIVATE KEY-----"));
    assertEquals("-----x", AppleClientSecret.stripPemArmor("-----x"));
  }
}
