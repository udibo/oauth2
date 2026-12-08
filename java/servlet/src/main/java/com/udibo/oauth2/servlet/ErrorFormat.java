package com.udibo.oauth2.servlet;

/** How a refusal's body is written. The status and challenge are the same either way. */
public enum ErrorFormat {
  /** RFC 6749 section 5.2: {@code error}, {@code error_description} and {@code error_uri}. */
  OAUTH2,
  /** RFC 9457 Problem Details as {@code application/problem+json}. */
  PROBLEM_DETAILS
}
