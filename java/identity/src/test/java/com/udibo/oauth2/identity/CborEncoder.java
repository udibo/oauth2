package com.udibo.oauth2.identity;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/** A minimal CBOR encoder for test fixtures: integers, byte and text strings, arrays and maps. */
final class CborEncoder {
  private CborEncoder() {}

  static void head(ByteArrayOutputStream out, int major, long value) {
    int m = major << 5;
    if (value < 24) {
      out.write(m | (int) value);
    } else if (value < 0x100) {
      out.write(m | 24);
      out.write((int) value);
    } else if (value < 0x1_0000) {
      out.write(m | 25);
      out.write((int) (value >> 8));
      out.write((int) value);
    } else if (value < 0x1_0000_0000L) {
      out.write(m | 26);
      for (int shift = 24; shift >= 0; shift -= 8) {
        out.write((int) (value >> shift));
      }
    } else {
      out.write(m | 27);
      for (int shift = 56; shift >= 0; shift -= 8) {
        out.write((int) (value >> shift));
      }
    }
  }

  static byte[] encode(Object value) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    write(out, value);
    return out.toByteArray();
  }

  private static void write(ByteArrayOutputStream out, Object value) {
    switch (value) {
      case Integer n -> write(out, (long) n);
      case Long n -> {
        if (n >= 0) {
          head(out, 0, n);
        } else {
          head(out, 1, -1 - n);
        }
      }
      case byte[] bytes -> {
        head(out, 2, bytes.length);
        out.writeBytes(bytes);
      }
      case String text -> {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        head(out, 3, bytes.length);
        out.writeBytes(bytes);
      }
      case List<?> items -> {
        head(out, 4, items.size());
        for (Object item : items) {
          write(out, item);
        }
      }
      case Map<?, ?> map -> {
        head(out, 5, map.size());
        for (Map.Entry<?, ?> entry : map.entrySet()) {
          write(out, entry.getKey());
          write(out, entry.getValue());
        }
      }
      case Boolean b -> out.write(b ? 0xF5 : 0xF4);
      default -> throw new IllegalArgumentException("unsupported fixture value");
    }
  }
}
