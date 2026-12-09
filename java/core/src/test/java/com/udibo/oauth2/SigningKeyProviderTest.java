package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class SigningKeyProviderTest {
  private static final SigningKey ES = SigningKey.generate(SigningAlgorithm.ES256);
  private static final SigningKey ES_OLD = SigningKey.generate(SigningAlgorithm.ES256);
  private static final SigningKey RS = SigningKey.generate(SigningAlgorithm.RS256);

  @Test
  void signsWithTheFirstKeyByDefaultAndTheNamedAlgorithmsKey() throws Exception {
    StaticSigningKeyProvider provider = new StaticSigningKeyProvider(List.of(ES, RS));
    assertSame(ES, provider.signingKey(null));
    assertSame(RS, provider.signingKey(SigningAlgorithm.RS256));
    assertEquals(
        List.of(SigningAlgorithm.ES256, SigningAlgorithm.RS256), provider.signingAlgorithms());
    assertEquals(List.of(ES.publicJwk(), RS.publicJwk()), provider.publicJwks());
    OAuth2Exception e =
        assertThrows(OAuth2Exception.class, () -> provider.signingKey(SigningAlgorithm.ML_DSA_44));
    assertTrue(e.getMessage().contains("no current ML-DSA-44 signing key"));
  }

  @Test
  void keepsASingleKeyProviderEs256Only() {
    assertEquals(
        List.of(SigningAlgorithm.ES256),
        new StaticSigningKeyProvider(List.of(ES)).signingAlgorithms());
  }

  @Test
  void refusesTwoCurrentKeysForOneAlgorithmOrKidAndAnEmptyList() {
    IllegalArgumentException same =
        assertThrows(
            IllegalArgumentException.class,
            () -> new StaticSigningKeyProvider(List.of(ES, ES_OLD)));
    assertTrue(same.getMessage().startsWith("more than one current ES256 signing key"));
    IllegalArgumentException kid =
        assertThrows(
            IllegalArgumentException.class, () -> new StaticSigningKeyProvider(List.of(ES, ES)));
    assertTrue(kid.getMessage().startsWith("two current signing keys share the kid"));
    IllegalArgumentException empty =
        assertThrows(IllegalArgumentException.class, () -> new StaticSigningKeyProvider(List.of()));
    assertEquals("at least one signing key is required", empty.getMessage());
    assertThrows(
        IllegalArgumentException.class,
        () -> new RotatingSigningKeyProvider(List.of(), List.of(ES)));
  }

  @Test
  void rotatesOneAlgorithmWhileAnotherStaysCurrent() throws Exception {
    RotatingSigningKeyProvider provider =
        new RotatingSigningKeyProvider(List.of(ES, RS), List.of(ES_OLD));
    assertSame(ES, provider.signingKey(null));
    assertSame(RS, provider.signingKey(SigningAlgorithm.RS256));
    assertEquals(
        List.of(ES.publicJwk(), RS.publicJwk(), ES_OLD.publicJwk()), provider.publicJwks());
    assertEquals(
        List.of(SigningAlgorithm.ES256, SigningAlgorithm.RS256), provider.signingAlgorithms());
  }

  @Test
  void keepsAPreviousKeysTokenVerifyingWhilePublished() throws Exception {
    String old = ES_OLD.signJwt(Map.of("sub", "a"), Map.of());
    RotatingSigningKeyProvider provider =
        new RotatingSigningKeyProvider(List.of(ES), List.of(ES_OLD));
    assertTrue(verifiesWithAny(old, provider.publicJwks()));
    RotatingSigningKeyProvider retired = new RotatingSigningKeyProvider(List.of(ES), List.of());
    assertTrue(!verifiesWithAny(old, retired.publicJwks()));
    assertEquals(new StaticSigningKeyProvider(List.of(ES)).publicJwks(), retired.publicJwks());
  }

  @Test
  void deDuplicatesAPreviousKeyThatSharesTheCurrentKid() {
    RotatingSigningKeyProvider provider =
        new RotatingSigningKeyProvider(List.of(ES), List.of(ES, ES_OLD, ES_OLD));
    assertEquals(List.of(ES.publicJwk(), ES_OLD.publicJwk()), provider.publicJwks());
  }

  @Test
  void treatsAProviderThatListsNoAlgorithmsAsEs256() throws Exception {
    SigningKeyProvider bare =
        new SigningKeyProvider() {
          @Override
          public SigningKey signingKey(@Nullable SigningAlgorithm alg) {
            return RS;
          }

          @Override
          public List<Map<String, Object>> publicJwks() {
            return List.of(RS.publicJwk());
          }
        };
    assertEquals(List.of(SigningAlgorithm.ES256), bare.signingAlgorithms());
    OAuth2Exception wrong =
        assertThrows(
            OAuth2Exception.class,
            () ->
                SigningKeyProvider.clientSigningKey(
                    bare, "app", SigningAlgorithm.ES256, "ID tokens"));
    assertTrue(
        wrong.getMessage().contains("the signing key provider returned a RS256 key for ES256"));
    OAuth2Exception missing =
        assertThrows(
            OAuth2Exception.class,
            () ->
                SigningKeyProvider.clientSigningKey(
                    bare, "app", SigningAlgorithm.RS256, "access tokens"));
    assertTrue(
        missing
            .getMessage()
            .contains(
                "client app requests RS256 access tokens, but no current RS256 signing key is"
                    + " configured"));
    assertSame(RS, SigningKeyProvider.clientSigningKey(bare, "app", null, "ID tokens"));
  }

  private static boolean verifiesWithAny(String jwt, List<Map<String, Object>> jwks) {
    return jwks.stream().anyMatch(jwk -> SigningKey.verifyJwt(jwt, jwk).isPresent());
  }
}
