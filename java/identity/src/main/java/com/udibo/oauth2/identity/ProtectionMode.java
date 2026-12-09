package com.udibo.oauth2.identity;

/** Whether an identity protection blocks or only reports. */
public enum ProtectionMode {
  /** Block the attempt (the default). */
  ENFORCE,
  /** Report the attempt and let it through, to observe thresholds before enforcing them. */
  LOG_ONLY
}
