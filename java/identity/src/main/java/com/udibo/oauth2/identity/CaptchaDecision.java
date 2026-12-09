package com.udibo.oauth2.identity;

/** Whether a request passed its CAPTCHA check. */
public enum CaptchaDecision {
  /** Let the request through. */
  PASS,
  /** Refuse the request. */
  FAIL
}
