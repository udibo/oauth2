package com.udibo.oauth2;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * A check endpoint's decision, after {@code spec/check.yaml}'s rules.
 *
 * @param subject the subject the decision is about
 * @param resource the resource asked about, or {@code null} when none was
 * @param results a decision for each asked permission, in the order asked, unmodifiable
 */
public record CheckPermissionsResult(
    String subject, @Nullable CheckResource resource, Map<String, Boolean> results) {
  /** Copies the results. */
  public CheckPermissionsResult {
    results = Collections.unmodifiableMap(new LinkedHashMap<>(results));
  }

  /**
   * Whether a permission was allowed.
   *
   * @param permission the permission
   * @return {@code true} only when the endpoint answered {@code true} for it
   */
  public boolean allowed(String permission) {
    return Boolean.TRUE.equals(results.get(permission));
  }
}
