import com.udibo.oauth2.*;
import com.udibo.oauth2.bff.*;
import com.udibo.oauth2.http.*;
import com.udibo.oauth2.identity.PasswordIdentityService;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.testing.MemoryAuthorizationServer;
import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.*;
import java.time.*;
import java.util.*;

class OAuthBench {
  static final String ISS = "https://auth.example.com", API = "https://api.example.com";

  record App(String id) implements Client {
    public Set<GrantType> grants() {
      return Set.of(
          GrantType.Standard.AUTHORIZATION_CODE,
          GrantType.Standard.CLIENT_CREDENTIALS,
          GrantType.Standard.REFRESH_TOKEN);
    }

    public List<String> redirectUris() {
      return List.of(API + "/cb");
    }
  }

  record Person(String id) implements User {
    public Optional<String> username() {
      return Optional.of("bench");
    }
  }

  static final App app = new App("client-1");
  static final Person user = new Person("user-1");

  interface Op {
    void run(int i) throws Exception;
  }

  static void check(boolean ok) {
    if (!ok) throw new AssertionError();
  }

  static String fresh() {
    return UUID.randomUUID().toString();
  }

  static Op grants(String mode, int n) throws Exception {
    var issuer = MemoryAuthorizationServer.<App, Person>builder().issuer(ISS).build();
    issuer.addUser(user, Secret.of("password"));
    issuer.addClient(app, Secret.of("secret"), user.id());
    var services = issuer.services();
    var requests = new HttpRequest[n];
    for (int i = 0; i < n; i++) {
      String v = fresh(), body = "grant_type=client_credentials";
      if (mode.equals("code")) {
        String verifier = fresh() + fresh();
        String challenge =
            Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(
                    MessageDigest.getInstance("SHA-256")
                        .digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        services
            .authorizationCodeService()
            .save(
                AuthorizationCode.builder(Secret.of(v), Instant.now().plusSeconds(600), app, user)
                    .challenge(challenge)
                    .challengeMethod("S256")
                    .build());
        body = "grant_type=authorization_code&code=" + v + "&code_verifier=" + verifier;
      } else if (mode.equals("refresh")) {
        var token = Token.<App, Person>builder(Secret.of(fresh()), app).user(user).build();
        services
            .tokenService()
            .saveRefreshToken(
                RefreshToken.of(token, Secret.of(v)).withFamily(fresh(), Instant.now()));
        body = "grant_type=refresh_token&refresh_token=" + v;
      }
      requests[i] =
          HttpRequest.builder("POST", URI.create(ISS + "/token"))
              .header("Content-Type", "application/x-www-form-urlencoded")
              .header(
                  "Authorization",
                  "Basic "
                      + Base64.getEncoder()
                          .encodeToString("client-1:secret".getBytes(StandardCharsets.UTF_8)))
              .body(body)
              .build();
    }
    return i -> {
      var res = issuer.server().handleTokenRequest(requests[i]);
      if (res.status() != 200) throw new AssertionError(res.status());
    };
  }

  static Op signature(String token, Map<String, Object> jwk) throws Exception {
    var b64 = Base64.getUrlDecoder();
    var point =
        new ECPoint(
            new BigInteger(1, b64.decode((String) jwk.get("x"))),
            new BigInteger(1, b64.decode((String) jwk.get("y"))));
    var params = AlgorithmParameters.getInstance("EC");
    params.init(new ECGenParameterSpec("secp256r1"));
    var key =
        KeyFactory.getInstance("EC")
            .generatePublic(
                new ECPublicKeySpec(point, params.getParameterSpec(ECParameterSpec.class)));
    int dot = token.lastIndexOf('.');
    byte[] message = token.substring(0, dot).getBytes(StandardCharsets.US_ASCII),
        sig = b64.decode(token.substring(dot + 1));
    return i -> {
      var verifier = Signature.getInstance("SHA256withECDSAinP1363Format");
      verifier.initVerify(key);
      verifier.update(message);
      check(verifier.verify(sig));
    };
  }

  static Op prepare(String mode, int n) throws Exception {
    if (Set.of("code", "refresh", "credentials").contains(mode)) return grants(mode, n);
    if (mode.equals("password")) {
      var hasher = new PasswordIdentityService();
      return i -> check(hasher.hash(Secret.of("benchmark")) != null);
    }
    if (mode.equals("cookie")) {
      var store = EncryptedCookieSessionStore.builder(Secret.of(fresh())).build();
      var data =
          SessionData.of(
                  new ClientToken(
                      Secret.of("access"), "Bearer", Secret.of("refresh"), null, null, null),
                  Instant.now())
              .withUser(Map.of("sub", user.id()));
      String cookie = store.create(data);
      return i ->
          check(!store.update(cookie, Objects.requireNonNull(store.read(cookie))).isEmpty());
    }
    var key = SigningKey.generate(SigningAlgorithm.ES256);
    var proof = DpopKey.generate();
    long now = Instant.now().getEpochSecond();
    var claims =
        new HashMap<String, Object>(
            Map.of(
                "iss",
                ISS,
                "aud",
                API,
                "sub",
                user.id(),
                "client_id",
                app.id(),
                "iat",
                now - 60,
                "exp",
                now + (mode.equals("expired") ? -45 : 3600),
                "scope",
                "read write",
                "jti",
                "token-1"));
    boolean bound = mode.equals("dpop");
    if (bound) claims.put("cnf", Map.of("jkt", proof.thumbprint()));
    String jwt = key.signJwt(claims, Map.of("typ", "at+jwt"));
    if (mode.equals("signature")) return signature(jwt, key.publicJwk());
    int[] loads = {0};
    var reader =
        JwksTokenReader.<App, Person>builder(ISS, API)
            .jwksUri(ISS + "/jwks")
            .client(c -> app)
            .user(c -> user)
            .transport((req, limits) -> {
              check(++loads[0] == 1);
              return HttpResponse.of(
                  200,
                  HttpHeaders.of("Content-Type", "application/json"),
                  Json.write(Map.of("keys", List.of(key.publicJwk()))));
            })
            .build();
    reader.getToken(jwt);
    check(loads[0] == 1);
    var builder = ResourceServer.builder(reader).origin(API);
    if (bound)
      builder.dpop(DpopVerifier.builder().replayStore(MemoryDpopReplayStore.create()).build());
    var server = builder.build();
    var inputs = new HttpRequest[n];
    for (int i = 0; i < n; i++) {
      var req = HttpRequest.builder("GET", URI.create(API + "/"));
      if (bound)
        req.header("DPoP", proof.proof("GET", API + "/", Secret.of(jwt), null, Clock.systemUTC()))
            .header("Authorization", "DPoP " + jwt);
      else if (!mode.equals("missing"))
        req.header("Authorization", "Bearer " + (mode.equals("broken") ? "broken" : jwt));
      inputs[i] = req.build();
    }
    var expected =
        switch (mode) {
          case "missing" -> ErrorCode.Standard.ACCESS_DENIED;
          case "broken", "expired" -> ErrorCode.Standard.INVALID_TOKEN;
          default -> null;
        };
    return i -> {
      try {
        check(server.authenticate(inputs[i]) != null && expected == null);
      } catch (OAuth2Exception e) {
        if (e.code() != expected) throw e;
      }
    };
  }

  static long heap() throws Exception {
    System.gc();
    Thread.sleep(50);
    return Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();
  }

  static double batch(String mode, int n) throws Exception {
    var op = prepare(mode, n);
    long start = System.nanoTime();
    for (int i = 0; i < n; i++) op.run(i);
    return (System.nanoTime() - start) / (double) n;
  }

  public static void main(String[] args) throws Exception {
    for (String mode : args) {
      if (!Set.of(
              "bearer",
              "signature",
              "dpop",
              "code",
              "refresh",
              "credentials",
              "cookie",
              "missing",
              "broken",
              "expired",
              "password",
              "load",
              "memory")
          .contains(mode)) throw new IllegalArgumentException(mode);
      if (mode.equals("load")) {
        long t = System.nanoTime();
        Class.forName("com.udibo.oauth2.ResourceServer");
        System.out.println(System.nanoTime() - t);
        continue;
      }
      if (mode.equals("memory")) {
        var op = prepare("bearer", 1);
        for (int i = 0; i < 10000; i++) op.run(0);
        for (int j = 0; j <= 10; j++) {
          if (j > 0) for (int i = 0; i < 10000; i++) op.run(0);
          System.out.println(j * 10000 + " " + heap());
        }
        continue;
      }
      int n =
          switch (mode) {
            case "password" -> 2;
            case "bearer", "dpop", "signature", "expired" -> 300;
            case "broken", "missing" -> 15000;
            default -> 2000;
          };
      if (Boolean.getBoolean("smoke")) {
        batch(mode, 2);
        System.out.println(mode);
        continue;
      }
      for (int i = 0; i < 3; i++) batch(mode, n);
      double last = batch(mode, n);
      for (int i = 0; i < 35; i++) {
        double ns = batch(mode, n);
        System.out.println(mode + " " + last + " " + ns);
        if (Math.abs(ns / last - 1) < .05) {
          System.out.println("mean " + mode + " " + 2e9 / (ns + last));
          break;
        }
        last = ns;
        if (i == 34) throw new AssertionError("unstable " + mode);
      }
    }
  }
}
