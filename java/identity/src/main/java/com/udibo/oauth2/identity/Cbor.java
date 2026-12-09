package com.udibo.oauth2.identity;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.jspecify.annotations.Nullable;

/**
 * A small, strict CBOR (RFC 8949) reader for WebAuthn: attestation objects, COSE keys and
 * authenticator extensions. Definite lengths only; tags, duplicate map keys, invalid UTF-8 and map
 * keys other than integers and text are refused. Every length is bounded by the input left, nesting
 * by {@link #MAX_DEPTH} and container sizes by {@link #MAX_ELEMENTS}, so hostile input can neither
 * throw anything but {@link CborException} nor allocate much.
 *
 * <p>Minimal mode also refuses any head longer than needed, any float, any argument above 2^53 - 1
 * and non-ASCII text, so the bytes read are exactly what re-encoding the value gives:
 * SimpleWebAuthn re-encodes the credential public key and the extensions map and advances by the
 * re-encoded length.
 */
sealed interface Cbor {
  /** The deepest nesting accepted. */
  int MAX_DEPTH = 16;

  /** The most items in one array or entries in one map. */
  long MAX_ELEMENTS = 64;

  /** An unsigned integer (major type 0); the 64 bits read as unsigned. */
  record Unsigned(long value) implements Cbor {}

  /** A negative integer {@code -1 - n} (major type 1), holding {@code n} as unsigned bits. */
  record Negative(long n) implements Cbor {}

  /** A byte string. */
  @SuppressWarnings("ArrayRecordComponent")
  record Bytes(byte[] value) implements Cbor {}

  /** A text string. */
  record Text(String value) implements Cbor {}

  /** An array. */
  record Array(List<Cbor> items) implements Cbor {}

  /** A map entry. */
  record Entry(Cbor key, Cbor value) {}

  /** A map, in encoded order. */
  record MapItem(List<Entry> entries) implements Cbor {
    @Nullable Cbor get(Cbor key) {
      for (Entry entry : entries) {
        if (entry.key().equals(key)) {
          return entry.value();
        }
      }
      return null;
    }
  }

  /** {@code false} or {@code true}. */
  record Bool(boolean value) implements Cbor {}

  /** {@code null} or {@code undefined}. */
  record Simple(int value) implements Cbor {}

  /** A half, single or double float, as its raw bits. */
  record FloatItem(long bits) implements Cbor {}

  /** Thrown for input that is not CBOR this reader accepts. */
  final class CborException extends Exception {
    private static final long serialVersionUID = 1L;

    CborException(String message) {
      super("malformed CBOR: " + message, null, false, false);
    }
  }

  /**
   * An item and where the bytes after it start.
   *
   * @param item the item
   * @param end the offset just past it
   */
  record Read(Cbor item, int end) {}

  /**
   * The value under {@code key} in a map.
   *
   * @param item the map, or any other item (which has no value)
   * @param key the text key
   * @return the value, or {@code null}
   */
  static @Nullable Cbor get(@Nullable Cbor item, String key) {
    return item instanceof MapItem map ? map.get(new Text(key)) : null;
  }

  /**
   * The value under the integer {@code key} in a map.
   *
   * @param item the map, or any other item (which has no value)
   * @param key the integer key
   * @return the value, or {@code null}
   */
  static @Nullable Cbor get(@Nullable Cbor item, long key) {
    if (!(item instanceof MapItem map)) {
      return null;
    }
    return map.get(key >= 0 ? new Unsigned(key) : new Negative(-1 - key));
  }

  /**
   * The integer value of an item, when it is an integer that fits a {@code long}.
   *
   * @param item the item
   * @return the value, or {@code null}
   */
  static @Nullable Long asLong(@Nullable Cbor item) {
    if (item instanceof Unsigned unsigned && unsigned.value() >= 0) {
      return unsigned.value();
    }
    if (item instanceof Negative negative && negative.n() >= 0) {
      return -1 - negative.n();
    }
    return null;
  }

  /**
   * Reads the item starting at {@code offset}.
   *
   * @param input the bytes
   * @param offset where the item starts
   * @param minimal whether to refuse what re-encoding would change
   * @return the item and the offset after it
   * @throws CborException when the bytes are not an accepted item
   */
  static Read decodeFirst(byte[] input, int offset, boolean minimal) throws CborException {
    Reader reader = new Reader(input, offset, minimal);
    Cbor item = reader.item(0);
    return new Read(item, reader.position);
  }

  /**
   * Reads {@code input} as exactly one item.
   *
   * @param input the bytes
   * @param minimal whether to refuse what re-encoding would change
   * @return the item
   * @throws CborException when the bytes are not exactly one accepted item
   */
  static Cbor decode(byte[] input, boolean minimal) throws CborException {
    Read read = decodeFirst(input, 0, minimal);
    if (read.end() != input.length) {
      throw new CborException("trailing bytes");
    }
    return read.item();
  }

  /** The decoder state. */
  final class Reader {
    private static final long MAX_SAFE_INTEGER = (1L << 53) - 1;

    private final byte[] input;
    private final boolean minimal;
    private int position;

    private Reader(byte[] input, int position, boolean minimal) {
      this.input = input;
      this.position = position;
      this.minimal = minimal;
    }

    private int remaining() {
      return input.length - position;
    }

    private int nextByte() throws CborException {
      if (position >= input.length) {
        throw new CborException("truncated");
      }
      return input[position++] & 0xFF;
    }

    private byte[] take(long length) throws CborException {
      if (length < 0 || length > remaining()) {
        throw new CborException("truncated");
      }
      int len = (int) length;
      byte[] bytes = new byte[len];
      System.arraycopy(input, position, bytes, 0, len);
      position += len;
      return bytes;
    }

    private long fixed(int size) throws CborException {
      if (size > remaining()) {
        throw new CborException("truncated");
      }
      long value = 0;
      for (int i = 0; i < size; i++) {
        value = (value << 8) | (input[position++] & 0xFF);
      }
      return value;
    }

    private long argument(int info) throws CborException {
      if (info <= 23) {
        return info;
      }
      long value;
      long minimum;
      switch (info) {
        case 24 -> {
          value = fixed(1);
          minimum = 24;
        }
        case 25 -> {
          value = fixed(2);
          minimum = 0x100;
        }
        case 26 -> {
          value = fixed(4);
          minimum = 0x1_0000;
        }
        case 27 -> {
          value = fixed(8);
          minimum = 0x1_0000_0000L;
        }
        case 31 -> throw new CborException("indefinite length");
        default -> throw new CborException("reserved additional information");
      }
      if (minimal && Long.compareUnsigned(value, minimum) < 0) {
        throw new CborException("non-minimal head");
      }
      if (minimal && Long.compareUnsigned(value, MAX_SAFE_INTEGER) > 0) {
        throw new CborException("argument above 2^53 - 1");
      }
      return value;
    }

    private int count(long count, int perElement) throws CborException {
      if (Long.compareUnsigned(count, MAX_ELEMENTS) > 0 || count * perElement > remaining()) {
        throw new CborException("too many elements");
      }
      return (int) count;
    }

    private Cbor item(int depth) throws CborException {
      if (depth > MAX_DEPTH) {
        throw new CborException("nested too deeply");
      }
      int initial = nextByte();
      int major = initial >> 5;
      int info = initial & 0x1F;
      return switch (major) {
        case 0 -> new Unsigned(argument(info));
        case 1 -> new Negative(argument(info));
        case 2 -> new Bytes(take(argument(info)));
        case 3 -> text(take(argument(info)));
        case 4 -> {
          int count = count(argument(info), 1);
          List<Cbor> items = new ArrayList<>(count);
          for (int i = 0; i < count; i++) {
            items.add(item(depth + 1));
          }
          yield new Array(List.copyOf(items));
        }
        case 5 -> {
          int count = count(argument(info), 2);
          List<Entry> entries = new ArrayList<>(count);
          for (int i = 0; i < count; i++) {
            Cbor key = item(depth + 1);
            if (!(key instanceof Unsigned || key instanceof Negative || key instanceof Text)) {
              throw new CborException("map key is not an integer or text");
            }
            for (Entry existing : entries) {
              if (existing.key().equals(key)) {
                throw new CborException("duplicate map key");
              }
            }
            entries.add(new Entry(key, item(depth + 1)));
          }
          yield new MapItem(List.copyOf(entries));
        }
        case 6 -> throw new CborException("tags are not accepted");
        default -> simple(info);
      };
    }

    private Cbor text(byte[] bytes) throws CborException {
      if (minimal) {
        for (byte b : bytes) {
          if (b < 0) {
            throw new CborException("non-ASCII text");
          }
        }
      }
      try {
        return new Text(
            StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString());
      } catch (CharacterCodingException e) {
        throw new CborException("invalid UTF-8");
      }
    }

    private Cbor simple(int info) throws CborException {
      return switch (info) {
        case 20 -> new Bool(false);
        case 21 -> new Bool(true);
        case 22, 23 -> new Simple(info);
        case 25, 26, 27 -> {
          if (minimal) {
            throw new CborException("float");
          }
          yield new FloatItem(fixed(info == 25 ? 2 : info == 26 ? 4 : 8));
        }
        case 31 -> throw new CborException("unexpected break");
        default -> throw new CborException("unassigned simple value");
      };
    }
  }
}
