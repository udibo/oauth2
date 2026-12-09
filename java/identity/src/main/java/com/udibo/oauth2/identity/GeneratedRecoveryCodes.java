package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.util.List;

/**
 * A freshly generated recovery-code set.
 *
 * @param codes the codes, such as {@code 4Q7MB2XW-9ZHT3KVR}; show them once
 * @param hashes the hash of each code, index-aligned with {@code codes}; persist these
 */
public record GeneratedRecoveryCodes(List<Secret> codes, List<String> hashes) {
  /**
   * Copies the lists and checks they align.
   *
   * @param codes the codes
   * @param hashes their hashes
   */
  public GeneratedRecoveryCodes {
    codes = List.copyOf(codes);
    hashes = List.copyOf(hashes);
    if (codes.size() != hashes.size()) {
      throw new IllegalArgumentException("codes and hashes must align");
    }
  }
}
