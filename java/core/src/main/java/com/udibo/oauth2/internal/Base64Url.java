package com.udibo.oauth2.internal;

import com.udibo.oauth2.crypto.Crypto;

/** Canonical base64url, as JWS segments and JWK members need it (RFC 7515 section 2). */
public final class Base64Url {
  private Base64Url() {}

  /**
   * Decodes unpadded base64url, refusing padding, characters outside the alphabet and non-zero
   * trailing bits: the text must be exactly what encoding the bytes gives.
   *
   * @param text the encoded text
   * @return the bytes
   * @throws IllegalArgumentException when the text is not canonical
   */
  public static byte[] decodeStrict(String text) {
    if (text.indexOf('=') >= 0) {
      throw new IllegalArgumentException("padded base64url");
    }
    byte[] bytes = Crypto.base64urlDecode(text);
    if (!Crypto.base64urlEncode(bytes).equals(text)) {
      throw new IllegalArgumentException("non-canonical base64url");
    }
    return bytes;
  }
}
