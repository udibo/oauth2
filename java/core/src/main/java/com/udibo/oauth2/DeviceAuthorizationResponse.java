package com.udibo.oauth2;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A device authorization response (RFC 8628 section 3.2), from {@link
 * DirectClient#startDeviceAuthorization}. Show {@code userCode().expose()} and {@link
 * #verificationUri()} to the user, then pass {@link #deviceCode()}, {@link #interval()} and {@link
 * #expiresAt()} to {@link DirectClient#pollDeviceToken}.
 *
 * @param deviceCode the device code to poll with
 * @param userCode the code the user enters
 * @param verificationUri where the user enters the code
 * @param verificationUriComplete a URI that carries the code, or {@code null}
 * @param expiresAt when the device code expires
 * @param interval the least time between polls
 */
public record DeviceAuthorizationResponse(
    Secret deviceCode,
    Secret userCode,
    String verificationUri,
    @Nullable Secret verificationUriComplete,
    Instant expiresAt,
    Duration interval) {
  /** Checks the required fields. */
  public DeviceAuthorizationResponse {
    Objects.requireNonNull(deviceCode, "deviceCode");
    Objects.requireNonNull(userCode, "userCode");
    Objects.requireNonNull(verificationUri, "verificationUri");
    Objects.requireNonNull(expiresAt, "expiresAt");
    Objects.requireNonNull(interval, "interval");
  }
}
