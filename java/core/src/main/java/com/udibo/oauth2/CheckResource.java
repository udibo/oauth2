package com.udibo.oauth2;

/**
 * The resource a permission check asks about.
 *
 * @param type the resource's type, such as {@code organization}
 * @param id the resource's id
 */
public record CheckResource(String type, String id) {
  /**
   * Checks the members.
   *
   * @throws IllegalArgumentException when either is empty
   */
  public CheckResource {
    if (type.isEmpty() || id.isEmpty()) {
      throw new IllegalArgumentException("a resource needs a type and an id");
    }
  }
}
