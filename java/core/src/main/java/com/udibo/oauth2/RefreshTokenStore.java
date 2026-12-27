package com.udibo.oauth2;

import java.time.Duration;
import org.jspecify.annotations.Nullable;

/**
 * A {@link TokenStore} the refresh token grant can rotate through.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface RefreshTokenStore<TClient extends Client, TUser extends User>
    extends TokenStore<TClient, TUser> {
  /**
   * Claims {@code current} and saves {@code next} as one step, stamping the rotated-out tombstone
   * with its rotation time and making it visible no later than the claim. When the save fails after
   * the claim, put the claim back.
   *
   * @param current the refresh token being rotated out
   * @param next its successor
   * @return the saved successor, or {@code null}, saving nothing, when {@code current} is no longer
   *     live or either token's family was revoked
   * @throws Exception when the store fails
   */
  @Nullable RefreshToken<TClient, TUser> rotate(
      RefreshToken<TClient, TUser> current, RefreshToken<TClient, TUser> next) throws Exception;

  /**
   * Whether the family has a live refresh token that has not expired.
   *
   * @param familyId the family
   * @return whether one is live
   * @throws Exception when the store fails
   */
  boolean hasLiveRefreshToken(String familyId) throws Exception;

  /**
   * Whether {@code tombstone} was rotated out no more than {@code grace} ago, judged from the
   * rotation time the store recorded, not the one on the record passed in.
   *
   * @param tombstone the rotated-out record
   * @param grace the grace period
   * @return whether it is inside the grace; {@code false} for a token never rotated out
   * @throws Exception when the store fails
   */
  boolean isWithinReplayGrace(RefreshToken<TClient, TUser> tombstone, Duration grace)
      throws Exception;
}
