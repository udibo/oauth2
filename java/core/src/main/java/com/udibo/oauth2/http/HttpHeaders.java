package com.udibo.oauth2.http;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Immutable HTTP header fields in the order they were added. Names compare without regard to case.
 *
 * <p>Every name must be an RFC 9110 token and every value free of control characters other than
 * horizontal tab, so a header can never smuggle a line break into a request or response.
 */
public final class HttpHeaders {
  /** No header fields. */
  public static final HttpHeaders EMPTY = new HttpHeaders(List.of());

  /**
   * One header field.
   *
   * @param name the field name, as spelled
   * @param value the field value
   */
  public record Field(String name, String value) {
    /**
     * Checks the name and value.
     *
     * @throws IllegalArgumentException when the name is not a token or the value holds a control
     *     character or a character outside Latin-1
     */
    public Field {
      if (!isToken(name)) {
        throw new IllegalArgumentException("invalid header name");
      }
      if (!isValue(value)) {
        throw new IllegalArgumentException("invalid value for header " + name);
      }
    }
  }

  private final List<Field> fields;

  private HttpHeaders(List<Field> fields) {
    this.fields = fields;
  }

  /**
   * Header fields from name and value pairs.
   *
   * @param namesAndValues a name, its value, the next name, and so on
   * @return the headers
   * @throws IllegalArgumentException for an odd count or an invalid field
   */
  public static HttpHeaders of(String... namesAndValues) {
    if (namesAndValues.length % 2 != 0) {
      throw new IllegalArgumentException("headers come in name and value pairs");
    }
    Builder builder = builder();
    for (int i = 0; i < namesAndValues.length; i += 2) {
      builder.add(namesAndValues[i], namesAndValues[i + 1]);
    }
    return builder.build();
  }

  /**
   * Header fields from a map of names to values, each value list in order.
   *
   * @param map the fields
   * @return the headers
   * @throws IllegalArgumentException for an invalid field
   */
  public static HttpHeaders of(Map<String, ? extends List<String>> map) {
    Builder builder = builder();
    map.forEach((name, values) -> values.forEach(value -> builder.add(name, value)));
    return builder.build();
  }

  /**
   * A builder for header fields.
   *
   * @return an empty builder
   */
  public static Builder builder() {
    return new Builder();
  }

  /**
   * Every field, in order.
   *
   * @return an unmodifiable list
   */
  public List<Field> fields() {
    return fields;
  }

  /**
   * The first value of a field.
   *
   * @param name the field name, in any case
   * @return the value, or empty when the field is absent
   */
  public Optional<String> first(String name) {
    for (Field field : fields) {
      if (field.name().equalsIgnoreCase(name)) {
        return Optional.of(field.value());
      }
    }
    return Optional.empty();
  }

  /**
   * Every value of a field, in order.
   *
   * @param name the field name, in any case
   * @return an unmodifiable list, empty when the field is absent
   */
  public List<String> all(String name) {
    List<String> values = new ArrayList<>();
    for (Field field : fields) {
      if (field.name().equalsIgnoreCase(name)) {
        values.add(field.value());
      }
    }
    return Collections.unmodifiableList(values);
  }

  /**
   * Whether a field is present.
   *
   * @param name the field name, in any case
   * @return whether at least one field has the name
   */
  public boolean contains(String name) {
    return first(name).isPresent();
  }

  /**
   * A builder that starts with these fields.
   *
   * @return a builder holding a copy of the fields
   */
  public Builder toBuilder() {
    Builder builder = new Builder();
    builder.fields.addAll(fields);
    return builder;
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof HttpHeaders headers && normalized().equals(headers.normalized());
  }

  @Override
  public int hashCode() {
    return normalized().hashCode();
  }

  private List<Field> normalized() {
    List<Field> list = new ArrayList<>(fields.size());
    for (Field field : fields) {
      list.add(new Field(field.name().toLowerCase(Locale.ROOT), field.value()));
    }
    return list;
  }

  /**
   * The field names, without values: values may hold credentials.
   *
   * @return the names in order
   */
  @Override
  public String toString() {
    List<String> names = new ArrayList<>(fields.size());
    for (Field field : fields) {
      names.add(field.name());
    }
    return "HttpHeaders" + names;
  }

  /** Collects header fields. */
  public static final class Builder {
    private final List<Field> fields = new ArrayList<>();

    private Builder() {}

    /**
     * Appends a field.
     *
     * @param name the field name
     * @param value the field value
     * @return this builder
     * @throws IllegalArgumentException for an invalid field
     */
    public Builder add(String name, String value) {
      fields.add(new Field(name, value));
      return this;
    }

    /**
     * Replaces every field with the name by one field.
     *
     * @param name the field name, in any case
     * @param value the field value
     * @return this builder
     * @throws IllegalArgumentException for an invalid field
     */
    public Builder set(String name, String value) {
      Field field = new Field(name, value);
      remove(name);
      fields.add(field);
      return this;
    }

    /**
     * Removes every field with the name.
     *
     * @param name the field name, in any case
     * @return this builder
     */
    public Builder remove(String name) {
      fields.removeIf(field -> field.name().equalsIgnoreCase(name));
      return this;
    }

    /**
     * The headers collected so far.
     *
     * @return immutable headers
     */
    public HttpHeaders build() {
      return fields.isEmpty() ? EMPTY : new HttpHeaders(List.copyOf(fields));
    }
  }

  static boolean isToken(String text) {
    if (text.isEmpty()) {
      return false;
    }
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      boolean ok =
          (c >= 'a' && c <= 'z')
              || (c >= 'A' && c <= 'Z')
              || (c >= '0' && c <= '9')
              || "!#$%&'*+-.^_`|~".indexOf(c) >= 0;
      if (!ok) {
        return false;
      }
    }
    return true;
  }

  private static boolean isValue(String text) {
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if ((c < 0x20 && c != '\t') || c == 0x7f || c > 0xff) {
        return false;
      }
    }
    return true;
  }
}
