package com.udibo.oauth2.cli;

import com.udibo.oauth2.internal.Json;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/** JSON indented by two spaces, as {@code JSON.stringify(value, null, 2)} writes it. */
final class PrettyJson {
  private PrettyJson() {}

  static String write(@Nullable Object value) {
    StringBuilder out = new StringBuilder();
    write(out, value, "");
    return out.toString();
  }

  private static void write(StringBuilder out, @Nullable Object value, String indent) {
    String inner = indent + "  ";
    if (value instanceof Map<?, ?> map && !map.isEmpty()) {
      out.append("{\n");
      boolean first = true;
      for (Map.Entry<?, ?> entry : map.entrySet()) {
        if (!first) {
          out.append(",\n");
        }
        first = false;
        out.append(inner).append(Json.write(String.valueOf(entry.getKey()))).append(": ");
        write(out, entry.getValue(), inner);
      }
      out.append('\n').append(indent).append('}');
    } else if (value instanceof List<?> list && !list.isEmpty()) {
      out.append("[\n");
      for (int i = 0; i < list.size(); i++) {
        if (i > 0) {
          out.append(",\n");
        }
        out.append(inner);
        write(out, list.get(i), inner);
      }
      out.append('\n').append(indent).append(']');
    } else {
      out.append(Json.write(value));
    }
  }
}
