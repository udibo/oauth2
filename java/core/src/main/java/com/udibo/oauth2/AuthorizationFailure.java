package com.udibo.oauth2;

/**
 * The first condition of a {@link RequireConditions} an {@link Authorization} does not satisfy.
 * Scope is never reported here: the resource server enforces it with the RFC 6750 {@code
 * insufficient_scope} challenge.
 */
public sealed interface AuthorizationFailure {
  /**
   * The refusal's description, such as {@code requires permission: posts:write}.
   *
   * @return the description
   */
  String description();

  /**
   * The credential was not issued in the required organization.
   *
   * @param required the requirement
   */
  record Organization(OrganizationRequirement required) implements AuthorizationFailure {
    @Override
    public String description() {
      String name =
          switch (required) {
            case OrganizationRequirement.Any any -> "an active organization";
            case OrganizationRequirement.Is is ->
                switch (is.organization()) {
                  case OrganizationMatch.Id id -> id.id();
                  case OrganizationMatch.Slug slug -> "slug " + slug.slug();
                };
          };
      return "requires organization: " + name;
    }
  }

  /**
   * The subject lacks a role or permission.
   *
   * @param kind what is missing
   * @param required the missing role or permission
   */
  record Missing(Kind kind, String required) implements AuthorizationFailure {
    @Override
    public String description() {
      return kind.label + ": " + required;
    }
  }

  /** What a {@link Missing} failure lacks. */
  enum Kind {
    /** An issuer-wide role. */
    ROLE("requires role"),
    /** A role in the active organization. */
    ORG_ROLE("requires organization role"),
    /** A permission. */
    PERMISSION("requires permission");

    private final String label;

    Kind(String label) {
      this.label = label;
    }
  }
}
