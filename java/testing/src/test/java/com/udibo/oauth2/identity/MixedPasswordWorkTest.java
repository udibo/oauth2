package com.udibo.oauth2.identity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.testing.TableIdentityUserStore;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class MixedPasswordWorkTest {
  private static final Secret PASSWORD = Secret.of("forest owl");
  private static final Secret SALT = Secret.of("00112233445566778899aabbccddeeff");

  @Test
  void everyNativeRefusalUsesTheSameWork() throws Exception {
    var pb = new PasswordIdentityService(8);
    var old = pb.hash(PASSWORD);
    var users = new TableIdentityUserStore();
    users.create(Map.of("identifier", "pb"), old);
    users.removeCredential(users.create(Map.of("identifier", "none"), old).id());
    users.create(Map.of("identifier", "argon"), new Argon2idPasswordHasher().hash(PASSWORD));
    users.create(
        Map.of("identifier", "bad"),
        new PasswordCredential(old.hash(), SALT, new PasswordHashParams("argon2id", 2)));
    for (boolean write : List.of(false, true)) {
      var calls = new ArrayList<String>();
      var hasher =
          new MixedPasswordHasher(
              write,
              false,
              pb,
              (pw, salt, cost) -> {
                calls.add("pb:" + cost);
                return Secret.of("1".repeat(64));
              },
              (pw, salt, memory) -> {
                calls.add("argon:" + memory);
                return Secret.of("2".repeat(64));
              });
      var service =
          IdentityService.builder(users).passwords(hasher).failedSignInFloor(Duration.ZERO).build();
      for (var id : List.of("absent", "none", "pb", "argon", "bad")) {
        calls.clear();
        assertTrue(service.signIn(id, Secret.of("wrong")).isEmpty());
        assertEquals(
            List.of("pb:8", "pb:1", "argon:19456", "argon:32768", "argon:65536"), calls, id);
      }
    }
  }

  @Test
  void acceptsBothMemoryProfilesAndChecksParameters() throws Exception {
    var forward = MixedPasswordHasher.writeArgon2id().withIterations(8);
    var argon = new Argon2idPasswordHasher();
    for (var entry :
        Map.of(
                19456,
                "794a6a97cb4276bbc583b3350b5e828d58b9422cf60d919f65960c202a162250",
                65536,
                "2164bd90a0b24e5c4d0aa30035d9e48fb19f49707afd8c6809ac023674b55b0e")
            .entrySet()) {
      int memory = entry.getKey();
      var params = new PasswordHashParams("argon2id", 2, "v=19,m=" + memory + ",p=1");
      var hash = Secret.of(entry.getValue());
      var row = new PasswordCredential(hash, SALT, params);
      assertTrue(forward.verify(PASSWORD, row));
      assertEquals(memory == 19456, forward.needsRehash(row));
      assertFalse(
          argon.verify(PASSWORD, new PasswordCredential(hash, Secret.of("Z".repeat(32)), params)));
      assertFalse(argon.verify(PASSWORD, new PasswordCredential(Secret.of("bad"), SALT, params)));
      assertFalse(
          argon.verify(
              PASSWORD, new PasswordCredential(hash, SALT, new PasswordHashParams("argon2id", 2))));
    }
    var pb = new PasswordIdentityService(8);
    var old = pb.hash(PASSWORD);
    for (var p :
        List.of(
            new PasswordHashParams(Passwords.PBKDF2_SHA256, 8, "bad"),
            new PasswordHashParams(Passwords.PBKDF2_SHA256, 10_000_001))) {
      assertFalse(
          pb.verify(
              PASSWORD,
              new PasswordCredential(
                  p.settings() == null
                      ? Secret.of(
                          "88903a0c0fca9750226f54d8a9e1e208f09d50f8616f415ebaa7ca9c670c40fd")
                      : old.hash(),
                  p.settings() == null ? SALT : old.salt(),
                  p)));
    }
    assertThrows(IllegalArgumentException.class, () -> forward.withIterations(10_000_001));
  }
}
