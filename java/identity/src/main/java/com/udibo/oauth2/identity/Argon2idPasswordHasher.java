package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.concurrent.Semaphore;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

/** Argon2id v19 with at most two concurrent derivations per shared instance. */
public final class Argon2idPasswordHasher implements PasswordHasher {
  private static final String SETTINGS = "v=19,m=32768,p=1";
  private final Semaphore slots = new Semaphore(2, true);

  /** Write 32 MiB, two passes, one lane. */
  public Argon2idPasswordHasher() {}

  private Secret derive(Secret password, String salt, int memory) throws InterruptedException {
    slots.acquire();
    try {
      byte[] key = Passwords.utf8(password.expose());
      byte[] digest = new byte[32];
      try {
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(
            new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(19)
                .withMemoryAsKB(memory)
                .withIterations(2)
                .withParallelism(1)
                .withSalt(HexFormat.of().parseHex(salt))
                .build());
        generator.generateBytes(key, digest);
        return Secret.of(HexFormat.of().formatHex(digest));
      } finally {
        Arrays.fill(key, (byte) 0);
        Arrays.fill(digest, (byte) 0);
      }
    } finally {
      slots.release();
    }
  }

  @Override
  public PasswordCredential hash(Secret password) throws InterruptedException {
    String salt = Passwords.generateSalt();
    return new PasswordCredential(
        derive(password, salt, 32768),
        Secret.of(salt),
        new PasswordHashParams("argon2id", 2, SETTINGS));
  }

  @Override
  public boolean verify(Secret password, PasswordCredential credential)
      throws InterruptedException {
    PasswordHashParams p = credential.params();
    int memory =
        p == null || p.settings() == null
            ? 0
            : switch (p.settings()) {
              case SETTINGS -> 32768;
              case "v=19,m=19456,p=1" -> 19456;
              case "v=19,m=65536,p=1" -> 65536;
              default -> 0;
            };
    String salt = credential.salt().expose();
    if (p == null
        || !p.algorithm().equals("argon2id")
        || p.iterations() != 2
        || memory == 0
        || !salt.matches("[0-9a-f]{32}")
        || !credential.hash().expose().matches("[0-9a-f]{64}")) {
      hash(password);
      return false;
    }
    Secret actual = derive(password, salt, memory);
    return Secret.same(credential.hash(), actual);
  }

  @Override
  public boolean needsRehash(PasswordCredential credential) {
    PasswordHashParams p = credential.params();
    return p != null && "v=19,m=19456,p=1".equals(p.settings());
  }
}
