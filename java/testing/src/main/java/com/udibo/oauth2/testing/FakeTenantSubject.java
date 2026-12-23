package com.udibo.oauth2.testing;

import java.util.Locale;
import java.util.Objects;

/**
 * Who a resource grant is for: a user, or an organization whose every member it admits.
 *
 * @param type the kind of subject
 * @param id the user's or the organization's id
 */
public record FakeTenantSubject(Type type, String id) {
  /** The kind of subject. */
  public enum Type {
    /** One person. */
    USER,
    /** Every member of an organization. */
    ORGANIZATION;

    /**
     * The wire name, {@code user} or {@code organization}.
     *
     * @return the name
     */
    public String value() {
      return name().toLowerCase(Locale.ROOT);
    }
  }

  /** Checks the fields. */
  public FakeTenantSubject {
    Objects.requireNonNull(type, "type");
    Objects.requireNonNull(id, "id");
  }

  /**
   * A user subject.
   *
   * @param id the user's id
   * @return the subject
   */
  public static FakeTenantSubject user(String id) {
    return new FakeTenantSubject(Type.USER, id);
  }

  /**
   * An organization subject.
   *
   * @param id the organization's id
   * @return the subject
   */
  public static FakeTenantSubject organization(String id) {
    return new FakeTenantSubject(Type.ORGANIZATION, id);
  }
}
