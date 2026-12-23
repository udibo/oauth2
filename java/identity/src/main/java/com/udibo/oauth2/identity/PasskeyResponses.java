package com.udibo.oauth2.identity;

import com.udibo.oauth2.internal.Json;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/** Lenient readers for the browser's {@code toJSON()} credential forms. */
final class PasskeyResponses {
  private PasskeyResponses() {}

  static Map<?, ?> object(String json) {
    if (!(Json.parse(json) instanceof Map<?, ?> map)) {
      throw new IllegalArgumentException("a passkey response is a JSON object");
    }
    return map;
  }

  static Map<?, ?> member(Map<?, ?> json, String name) {
    return json.get(name) instanceof Map<?, ?> map ? map : Map.of();
  }

  static String string(Map<?, ?> json, String name) {
    return json.get(name) instanceof String value ? value : "";
  }

  static @Nullable String optionalString(Map<?, ?> json, String name) {
    return json.get(name) instanceof String value ? value : null;
  }

  static List<String> strings(Map<?, ?> json, String name) {
    if (!(json.get(name) instanceof List<?> list)) {
      return List.of();
    }
    List<String> values = new ArrayList<>();
    for (Object item : list) {
      if (item instanceof String value) {
        values.add(value);
      }
    }
    return List.copyOf(values);
  }
}
