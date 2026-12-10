package com.udibo.oauth2.snippets;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.crypto.Seal;
import com.udibo.oauth2.crypto.SealKey;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

/** Javadoc samples for the crypto helpers. */
final class CryptoSnippets {
  private CryptoSnippets() {}

  static byte[] random() {
    // @start region="crypto"
    String token = Crypto.randomToken(); // 43 base64url characters
    byte[] bytes = Crypto.base64urlDecode(token); // 32 bytes
    // @end
    return bytes;
  }

  static Optional<byte[]> seal(SealKey key, byte[] plaintext) throws Exception {
    // @start region="seal"
    String sealed = Seal.seal(key, plaintext);
    Optional<byte[]> opened = Seal.unseal(key, sealed);
    // @end
    return opened;
  }

  static String sealKey() throws Exception {
    // @start region="seal-key"
    SealKey key = SealKey.derive(Secret.of(System.getenv("SESSION_SECRET")), "myapp:session:v1");
    String sealed = Seal.seal(key, "hello".getBytes(StandardCharsets.UTF_8));
    // @end
    return sealed;
  }
}
