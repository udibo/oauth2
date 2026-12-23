package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.util.Objects;

/**
 * Extra state an {@link IdentityUserStore#replaceCredential} write must still find, compared in the
 * same database operation as the credential.
 *
 * @param legacyCredential the imported foreign hash an upgrade-on-login verified; the write must
 *     fail unless {@link IdentityUserStore#getLegacyCredential} would still return exactly this
 *     value
 */
public record ReplaceCredentialBinding(Secret legacyCredential) {
  /**
   * Checks the field.
   *
   * @param legacyCredential the imported hash
   */
  public ReplaceCredentialBinding {
    Objects.requireNonNull(legacyCredential, "legacyCredential");
  }
}
