package com.udibo.oauth2.internal;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.core.ObjectReadContext;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.core.json.JsonFactory;

/**
 * Strict JSON for protocol values. Reading refuses repeated member names, trailing data, invalid
 * UTF-8 and nesting deeper than 64, and gives unmodifiable maps (member order kept), lists,
 * strings, booleans, {@code null}, {@link Long} for integers that fit, {@link BigInteger} for
 * larger ones and {@link BigDecimal} for the rest. Writing produces the compact form JavaScript's
 * {@code JSON.stringify} does for the same values.
 */
public final class Json {
  private static final JsonFactory FACTORY =
      JsonFactory.builder()
          .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
          .streamReadConstraints(
              StreamReadConstraints.builder().maxNestingDepth(64).maxNumberLength(1000).build())
          .build();

  private Json() {}

  /** Thrown when text is not acceptable JSON. The message never repeats the input. */
  public static final class JsonException extends IllegalArgumentException {
    private static final long serialVersionUID = 1L;

    JsonException(String message) {
      super(message);
    }
  }

  /**
   * Parses UTF-8 JSON.
   *
   * @param bytes the JSON
   * @return the value
   * @throws JsonException when the bytes are not acceptable JSON
   */
  public static @Nullable Object parse(byte[] bytes) {
    try (JsonParser parser = FACTORY.createParser(ObjectReadContext.empty(), bytes)) {
      JsonToken first = parser.nextToken();
      if (first == null) {
        throw new JsonException("empty JSON");
      }
      Object value = value(parser, first);
      if (parser.nextToken() != null) {
        throw new JsonException("trailing JSON data");
      }
      return value;
    } catch (JacksonException e) {
      throw new JsonException("invalid JSON");
    }
  }

  /**
   * Parses JSON text.
   *
   * @param text the JSON
   * @return the value
   * @throws JsonException when the text is not acceptable JSON
   */
  public static @Nullable Object parse(String text) {
    return parse(text.getBytes(StandardCharsets.UTF_8));
  }

  /**
   * Parses a JSON object.
   *
   * @param bytes the JSON
   * @return the object's members, in order
   * @throws JsonException when the bytes are not a JSON object
   */
  @SuppressWarnings("unchecked")
  public static Map<String, @Nullable Object> parseObject(byte[] bytes) {
    if (parse(bytes) instanceof Map<?, ?> map) {
      return (Map<String, @Nullable Object>) map;
    }
    throw new JsonException("expected a JSON object");
  }

  private static @Nullable Object value(JsonParser parser, JsonToken token) {
    return switch (token) {
      case START_OBJECT -> {
        Map<String, @Nullable Object> map = new LinkedHashMap<>();
        for (JsonToken t = parser.nextToken(); t != JsonToken.END_OBJECT; t = parser.nextToken()) {
          String name = parser.currentName();
          map.put(name, value(parser, parser.nextToken()));
        }
        yield Collections.unmodifiableMap(map);
      }
      case START_ARRAY -> {
        List<@Nullable Object> list = new ArrayList<>();
        for (JsonToken t = parser.nextToken(); t != JsonToken.END_ARRAY; t = parser.nextToken()) {
          list.add(value(parser, t));
        }
        yield Collections.unmodifiableList(list);
      }
      case VALUE_STRING -> parser.getString();
      case VALUE_NUMBER_INT -> {
        BigInteger n = parser.getBigIntegerValue();
        yield n.bitLength() < 64 ? (Object) n.longValue() : n;
      }
      case VALUE_NUMBER_FLOAT -> parser.getDecimalValue();
      case VALUE_TRUE -> true;
      case VALUE_FALSE -> false;
      case VALUE_NULL -> null;
      default -> throw new JsonException("unexpected JSON token");
    };
  }

  /**
   * Writes a value as compact JSON: maps (string keys, in iteration order), lists, strings,
   * booleans, {@code null}, and integral or {@link BigDecimal} numbers.
   *
   * @param value the value
   * @return the JSON text
   * @throws IllegalArgumentException for any other value, including floating-point numbers
   */
  public static String write(@Nullable Object value) {
    StringBuilder out = new StringBuilder();
    write(out, value);
    return out.toString();
  }

  private static void write(StringBuilder out, @Nullable Object value) {
    switch (value) {
      case null -> out.append("null");
      case String s -> string(out, s);
      case Boolean b -> out.append(b.booleanValue());
      case Long n -> out.append(n.longValue());
      case Integer n -> out.append(n.intValue());
      case BigInteger n -> out.append(n);
      case BigDecimal n -> out.append(n);
      case Map<?, ?> map -> {
        out.append('{');
        boolean first = true;
        for (Map.Entry<?, ?> entry : map.entrySet()) {
          if (!(entry.getKey() instanceof String key)) {
            throw new IllegalArgumentException("JSON member names are strings");
          }
          if (!first) {
            out.append(',');
          }
          first = false;
          string(out, key);
          out.append(':');
          write(out, entry.getValue());
        }
        out.append('}');
      }
      case List<?> list -> {
        out.append('[');
        for (int i = 0; i < list.size(); i++) {
          if (i > 0) {
            out.append(',');
          }
          write(out, list.get(i));
        }
        out.append(']');
      }
      default ->
          throw new IllegalArgumentException(
              "cannot write a " + value.getClass().getSimpleName() + " as JSON");
    }
  }

  private static void string(StringBuilder out, String s) {
    out.append('"');
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      switch (c) {
        case '"' -> out.append("\\\"");
        case '\\' -> out.append("\\\\");
        case '\b' -> out.append("\\b");
        case '\f' -> out.append("\\f");
        case '\n' -> out.append("\\n");
        case '\r' -> out.append("\\r");
        case '\t' -> out.append("\\t");
        default -> {
          boolean lone =
              (Character.isHighSurrogate(c)
                      && !(i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))))
                  || (Character.isLowSurrogate(c)
                      && !(i > 0 && Character.isHighSurrogate(s.charAt(i - 1))));
          if (c < 0x20 || lone) {
            out.append(String.format("\\u%04x", (int) c));
          } else {
            out.append(c);
          }
        }
      }
    }
    out.append('"');
  }
}
