package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.time.Instant;

/** Sends a one-time code: the only place the raw code exists. */
@FunctionalInterface
public interface OtpDelivery {
  /**
   * Delivers the code over your transport. It is not stored and cannot be recovered.
   *
   * @param code the raw code; call {@link Secret#expose()} for its text
   * @param expiresAt when the code expires
   * @param codeId the stored record's id, for {@link EmailOtpService#invalidateCode} when the send
   *     fails
   * @throws Exception when the send fails; the stored code stays active
   */
  void deliver(Secret code, Instant expiresAt, String codeId) throws Exception;
}
