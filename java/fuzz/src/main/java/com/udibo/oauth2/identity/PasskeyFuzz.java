package com.udibo.oauth2.identity;

/**
 * Fuzzes the passkey readers: CBOR in both encodings, authenticator data, COSE keys and DER
 * signatures.
 */
public final class PasskeyFuzz {
  private PasskeyFuzz() {}

  /**
   * One input.
   *
   * @param input the bytes
   */
  public static void fuzzerTestOneInput(byte[] input) {
    for (boolean minimal : new boolean[] {false, true}) {
      try {
        Cbor.decode(input, minimal);
      } catch (Cbor.CborException e) {
        // Refused.
      }
    }
    try {
      WebAuthn.parseAuthenticatorData(input);
    } catch (WebAuthn.Invalid e) {
      // Refused.
    }
    try {
      WebAuthn.readCoseKey(input);
    } catch (WebAuthn.Invalid e) {
      // Refused.
    }
    try {
      WebAuthn.derToRaw(input);
    } catch (WebAuthn.Invalid e) {
      // Refused.
    }
  }
}
