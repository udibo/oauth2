package com.udibo.oauth2.identity;

/** A user's TOTP enrollment stage, as {@link MfaService#enrollmentStatus} reports it. */
public enum MfaEnrollmentStatus {
  /** No credential and no enrollment in progress. */
  NONE,
  /**
   * Enrollment started but not confirmed: a secret is stored but does not authenticate yet. An
   * enrollment screen can resume instead of minting a fresh secret.
   */
  PENDING,
  /** A confirmed credential that {@link MfaService#verify} accepts. */
  ACTIVE
}
