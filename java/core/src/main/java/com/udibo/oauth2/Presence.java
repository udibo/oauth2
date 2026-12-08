package com.udibo.oauth2;

import java.util.Objects;
import java.util.function.Function;

/**
 * A field whose absence and {@code null} mean different things (rule 12 of the repository's {@code
 * PORTING.md}): {@link Absent}, {@link Null} or a {@link Value}. The fields that use it are listed
 * in {@code spec/presence.yaml}; every other optional field treats {@code null} as absent.
 *
 * <p>A store or wire format keeps the three states apart: it returns {@code null} as {@link Null}
 * and never drops it to {@link Absent}.
 *
 * {@snippet :
 * Presence<Long> maxAge = Presence.of(300L);
 * String check =
 *     switch (maxAge) {
 *       case Presence.Absent<Long> absent -> "not recorded";
 *       case Presence.Null<Long> none -> "not requested";
 *       case Presence.Value<Long> value -> "at most " + value.value() + " seconds";
 *     };
 * }
 *
 * @param <T> the type of the value
 */
public sealed interface Presence<T> permits Presence.Absent, Presence.Null, Presence.Value {
  /**
   * The field is absent.
   *
   * @param <T> the type of the value
   * @return the absent state
   */
  static <T> Presence<T> absent() {
    return new Absent<>();
  }

  /**
   * The field is present with {@code null}.
   *
   * @param <T> the type of the value
   * @return the null state
   */
  static <T> Presence<T> ofNull() {
    return new Null<>();
  }

  /**
   * The field is present with a value.
   *
   * @param value the value
   * @param <T> the type of the value
   * @return the value state
   */
  static <T> Presence<T> of(T value) {
    return new Value<>(value);
  }

  /**
   * Maps a present value, keeping the absent and null states.
   *
   * @param mapper the function to apply to a value
   * @param <R> the type of the result
   * @return the mapped presence
   */
  default <R> Presence<R> map(Function<? super T, ? extends R> mapper) {
    return switch (this) {
      case Absent<T> a -> new Absent<>();
      case Null<T> n -> new Null<>();
      case Value<T> v -> new Value<>(mapper.apply(v.value()));
    };
  }

  /**
   * The field is absent.
   *
   * @param <T> the type of the value
   */
  record Absent<T>() implements Presence<T> {}

  /**
   * The field is present with {@code null}.
   *
   * @param <T> the type of the value
   */
  record Null<T>() implements Presence<T> {}

  /**
   * The field is present with a value.
   *
   * @param value the value
   * @param <T> the type of the value
   */
  record Value<T>(T value) implements Presence<T> {
    /** Checks the value is not {@code null}; use {@link Null} for that. */
    public Value {
      Objects.requireNonNull(value, "value");
    }
  }
}
