package com.udibo.oauth2;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * An immutable OAuth 2.0 scope: an ordered set of RFC 6749 scope tokens (rule 10 of the
 * repository's {@code PORTING.md}, {@code spec/scope.yaml}).
 *
 * <p>Tokens are one or more NQCHAR characters ({@code %x21 / %x23-5B / %x5D-7E}) and compare
 * exactly and case-sensitively. Parsing keeps the first position of a repeated token; {@link
 * #toString()} joins the tokens with single spaces in that order. Two scopes with the same tokens
 * are {@linkplain #equals(Object) equal} whatever their order. Operations return new values.
 *
 * <p>The empty scope and an absent scope are different values: a field with no scope is {@code
 * null}, and {@link #EMPTY} is a scope with no tokens.
 *
 * {@snippet :
 * Scope granted = Scope.parse("read write");
 * boolean canRead = granted.contains("read"); // true
 * Scope narrowed = granted.intersection(Scope.parse("read admin")); // "read"
 * }
 */
public final class Scope implements Iterable<String> {
  /** The scope with no tokens. */
  public static final Scope EMPTY = new Scope(List.of());

  private final List<String> tokens;
  private final Set<String> set;

  private Scope(List<String> tokens) {
    this.tokens = tokens;
    this.set = Collections.unmodifiableSet(new LinkedHashSet<>(tokens));
  }

  /**
   * Parses a space-delimited scope string. The empty string is {@link #EMPTY}.
   *
   * @param scope the scope string
   * @return the scope
   * @throws ScopeSyntaxException when the string has a leading, trailing or doubled space, or a
   *     character outside NQCHAR
   */
  public static Scope parse(String scope) {
    Objects.requireNonNull(scope, "scope");
    if (scope.isEmpty()) {
      return EMPTY;
    }
    LinkedHashSet<String> seen = new LinkedHashSet<>();
    int start = 0;
    for (int i = 0; i <= scope.length(); i++) {
      if (i == scope.length() || scope.charAt(i) == ' ') {
        if (i == start) {
          throw new ScopeSyntaxException();
        }
        seen.add(scope.substring(start, i));
        start = i + 1;
      } else if (!isNqchar(scope.charAt(i))) {
        throw new ScopeSyntaxException();
      }
    }
    return new Scope(List.copyOf(seen));
  }

  /**
   * Parses a scope string, passing {@code null} through as an absent scope.
   *
   * @param scope the scope string, or {@code null}
   * @return the scope, or {@code null}
   * @throws ScopeSyntaxException when the string does not parse
   */
  public static @Nullable Scope parseNullable(@Nullable String scope) {
    return scope == null ? null : parse(scope);
  }

  /**
   * Builds a scope from individual tokens, keeping the first position of a repeated token.
   *
   * @param tokens the tokens
   * @return the scope
   * @throws ScopeSyntaxException when a token is empty or has a character outside NQCHAR
   */
  public static Scope of(Iterable<String> tokens) {
    LinkedHashSet<String> seen = new LinkedHashSet<>();
    for (String token : tokens) {
      if (!isToken(token)) {
        throw new ScopeSyntaxException();
      }
      seen.add(token);
    }
    return seen.isEmpty() ? EMPTY : new Scope(List.copyOf(seen));
  }

  /**
   * Builds a scope from individual tokens.
   *
   * @param tokens the tokens
   * @return the scope
   * @throws ScopeSyntaxException when a token is empty or has a character outside NQCHAR
   */
  public static Scope of(String... tokens) {
    return of(List.of(tokens));
  }

  /**
   * Whether {@code token} is one scope token: one or more NQCHAR characters.
   *
   * @param token the text to check
   * @return whether it is a valid token
   */
  public static boolean isToken(@Nullable String token) {
    if (token == null || token.isEmpty()) {
      return false;
    }
    for (int i = 0; i < token.length(); i++) {
      if (!isNqchar(token.charAt(i))) {
        return false;
      }
    }
    return true;
  }

  private static boolean isNqchar(char c) {
    return c >= 0x21 && c <= 0x7E && c != '"' && c != '\\';
  }

  /**
   * Whether the scope holds {@code token}, compared exactly.
   *
   * @param token the token
   * @return whether it is present
   */
  public boolean contains(String token) {
    return set.contains(token);
  }

  /**
   * Whether every token of {@code other} is in this scope: exact set containment.
   *
   * @param other the scope to check
   * @return whether this scope contains it
   */
  public boolean containsAll(Scope other) {
    return set.containsAll(other.set);
  }

  /**
   * The tokens of both scopes, this scope's first.
   *
   * @param other the other scope
   * @return the union
   */
  public Scope union(Scope other) {
    List<String> all = new ArrayList<>(tokens);
    all.addAll(other.tokens);
    return of(all);
  }

  /**
   * The tokens of this scope that are also in {@code other}, in this scope's order.
   *
   * @param other the other scope
   * @return the intersection
   */
  public Scope intersection(Scope other) {
    return of(tokens.stream().filter(other::contains).toList());
  }

  /**
   * The tokens of this scope that are not in {@code other}, in this scope's order.
   *
   * @param other the other scope
   * @return the difference
   */
  public Scope difference(Scope other) {
    return of(tokens.stream().filter(token -> !other.contains(token)).toList());
  }

  /**
   * The tokens in first-seen order.
   *
   * @return an unmodifiable list
   */
  public List<String> tokens() {
    return tokens;
  }

  /**
   * The number of tokens.
   *
   * @return the size
   */
  public int size() {
    return tokens.size();
  }

  /**
   * Whether the scope has no tokens.
   *
   * @return whether it is empty
   */
  public boolean isEmpty() {
    return tokens.isEmpty();
  }

  @Override
  public Iterator<String> iterator() {
    return tokens.iterator();
  }

  /**
   * Whether {@code obj} is a scope with the same tokens, whatever their order.
   *
   * @param obj the object to compare with
   * @return whether the scopes are equal
   */
  @Override
  public boolean equals(@Nullable Object obj) {
    return obj instanceof Scope other && set.equals(other.set);
  }

  @Override
  public int hashCode() {
    return set.hashCode();
  }

  /**
   * The tokens joined with single spaces, the form a request, response or JSON member carries.
   *
   * @return the scope string
   */
  @Override
  public String toString() {
    return String.join(" ", tokens);
  }
}
