package com.udibo.oauth2;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * A parsed {@code application/x-www-form-urlencoded} body, as an endpoint hands it to a grant: the
 * pairs in order, decoded as {@code spec/text.yaml}'s {@code formDecode} rule says. The token
 * endpoint parses a request's body once, and grants read their parameters from it.
 *
 * {@snippet :
 * Form body = Form.parse("grant_type=client_credentials&scope=read");
 * String grantType = body.first("grant_type"); // "client_credentials"
 * }
 */
public final class Form {
  /** A body with no parameters. */
  public static final Form EMPTY = new Form(List.of());

  private final List<Map.Entry<String, String>> pairs;

  private Form(List<Map.Entry<String, String>> pairs) {
    this.pairs = List.copyOf(pairs);
  }

  /**
   * Parses a form body.
   *
   * @param body the encoded body
   * @return the parameters
   */
  public static Form parse(String body) {
    return new Form(FormUrl.parse(Objects.requireNonNull(body, "body")));
  }

  /**
   * Parses a form body from its UTF-8 bytes.
   *
   * @param body the encoded body
   * @return the parameters
   */
  public static Form parse(byte[] body) {
    return parse(new String(body, StandardCharsets.UTF_8));
  }

  /**
   * A form holding {@code namesAndValues}, in order.
   *
   * @param namesAndValues alternating names and values
   * @return the form
   * @throws IllegalArgumentException when the count is odd
   */
  public static Form of(String... namesAndValues) {
    if (namesAndValues.length % 2 != 0) {
      throw new IllegalArgumentException("names and values must come in pairs");
    }
    List<Map.Entry<String, String>> pairs = new ArrayList<>();
    for (int i = 0; i < namesAndValues.length; i += 2) {
      pairs.add(Map.entry(namesAndValues[i], namesAndValues[i + 1]));
    }
    return new Form(pairs);
  }

  /**
   * The first value of {@code name}.
   *
   * @param name the parameter name
   * @return the value, or {@code null} when the body has none
   */
  public @Nullable String first(String name) {
    for (Map.Entry<String, String> pair : pairs) {
      if (pair.getKey().equals(name)) {
        return pair.getValue();
      }
    }
    return null;
  }

  /**
   * Every value of {@code name}, in order.
   *
   * @param name the parameter name
   * @return the values, empty when there are none
   */
  public List<String> all(String name) {
    List<String> values = new ArrayList<>();
    for (Map.Entry<String, String> pair : pairs) {
      if (pair.getKey().equals(name)) {
        values.add(pair.getValue());
      }
    }
    return List.copyOf(values);
  }

  /**
   * Whether the body names {@code name}, even with an empty value.
   *
   * @param name the parameter name
   * @return whether it is present
   */
  public boolean has(String name) {
    return first(name) != null;
  }

  /**
   * The parameter names, in first-seen order.
   *
   * @return the names
   */
  public Set<String> names() {
    Set<String> names = new LinkedHashSet<>();
    pairs.forEach(pair -> names.add(pair.getKey()));
    return names;
  }

  /**
   * The pairs, in order.
   *
   * @return the pairs
   */
  public List<Map.Entry<String, String>> pairs() {
    return pairs;
  }

  /**
   * The parameter names only: a form may hold credentials, so values never print.
   *
   * @return the names
   */
  @Override
  public String toString() {
    return "Form" + names();
  }
}
