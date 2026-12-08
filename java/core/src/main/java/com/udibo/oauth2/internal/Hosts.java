package com.udibo.oauth2.internal;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Locale;
import org.jspecify.annotations.Nullable;

/**
 * Reads a URL host the way the WHATWG URL standard does: an IPv6 literal in brackets, an IPv4
 * address in any of its decimal, octal and hex forms, or a name. {@code java.net.URI} and {@code
 * InetAddress} read these forms differently, so the parsers here are ports of the standard's.
 */
public final class Hosts {
  private Hosts() {}

  /** What {@link #parse} found. */
  public sealed interface Host {}

  /**
   * An IP literal.
   *
   * @param address the address the host normalizes to
   */
  public record Literal(InetAddress address) implements Host {}

  /**
   * A name, lower-cased, without a trailing dot.
   *
   * @param name the name
   */
  public record Name(String name) implements Host {}

  /** A host no URL parser accepts, such as a numeric host out of range or a broken IPv6 literal. */
  public record Invalid() implements Host {}

  /**
   * Classifies a URL host as {@code java.net.URI#getHost} or a WHATWG parser's {@code hostname}
   * gives it: an IPv6 literal keeps its brackets.
   *
   * @param host the host
   * @return a literal, a name or invalid
   */
  public static Host parse(String host) {
    if (host.isEmpty()) {
      return new Invalid();
    }
    if (host.charAt(0) == '[') {
      if (host.length() < 2 || host.charAt(host.length() - 1) != ']') {
        return new Invalid();
      }
      int[] pieces = ipv6(host.substring(1, host.length() - 1));
      if (pieces == null) {
        return new Invalid();
      }
      byte[] bytes = new byte[16];
      for (int i = 0; i < 8; i++) {
        bytes[2 * i] = (byte) (pieces[i] >> 8);
        bytes[2 * i + 1] = (byte) pieces[i];
      }
      return new Literal(address(bytes));
    }
    String lower = host.toLowerCase(Locale.ROOT);
    String[] parts = lower.split("\\.", -1);
    int count = parts.length;
    if (count > 1 && parts[count - 1].isEmpty()) {
      count--;
    }
    String last = parts[count - 1];
    if (!isDecimal(last) && ipv4Part(last) < 0) {
      if (lower.indexOf(':') >= 0) {
        return new Invalid();
      }
      return new Name(lower.endsWith(".") ? lower.substring(0, lower.length() - 1) : lower);
    }
    if (count > 4) {
      return new Invalid();
    }
    long value = 0;
    for (int i = 0; i < count; i++) {
      long n = ipv4Part(parts[i]);
      boolean isLast = i == count - 1;
      long limit = isLast ? (1L << (8 * (5 - count))) - 1 : 255;
      if (n < 0 || n > limit) {
        return new Invalid();
      }
      value = isLast ? (value << (8 * (5 - count))) | n : (value << 8) | n;
    }
    return new Literal(
        address(
            new byte[] {
              (byte) (value >> 24), (byte) (value >> 16), (byte) (value >> 8), (byte) value
            }));
  }

  private static InetAddress address(byte[] bytes) {
    try {
      return InetAddress.getByAddress(bytes);
    } catch (UnknownHostException e) {
      throw new IllegalStateException("an address of 4 or 16 bytes", e);
    }
  }

  private static boolean isDecimal(String s) {
    if (s.isEmpty()) {
      return false;
    }
    for (int i = 0; i < s.length(); i++) {
      if (!isDigit(s.charAt(i))) {
        return false;
      }
    }
    return true;
  }

  /** One IPv4 part in decimal, octal ({@code 0} prefix) or hex ({@code 0x}); -1 when invalid. */
  private static long ipv4Part(String part) {
    String digits = part;
    int radix = 10;
    if (digits.length() >= 2 && digits.charAt(0) == '0' && digits.charAt(1) == 'x') {
      digits = digits.substring(2);
      radix = 16;
      if (digits.isEmpty()) {
        return 0;
      }
    } else if (digits.length() > 1 && digits.charAt(0) == '0') {
      digits = digits.substring(1);
      radix = 8;
    } else if (digits.isEmpty()) {
      return -1;
    }
    long value = 0;
    for (int i = 0; i < digits.length(); i++) {
      int d = Character.digit(digits.charAt(i), radix);
      if (d < 0 || digits.charAt(i) >= 0x80) {
        return -1;
      }
      value = value * radix + d;
      if (value > 0xFFFFFFFFL) {
        // Larger than any part may be; the caller refuses it either way.
        return 1L << 32;
      }
    }
    return value;
  }

  /**
   * The WHATWG URL standard's IPv6 parser.
   *
   * @param input the text between the brackets
   * @return the eight 16-bit pieces, or {@code null} when the text is not an IPv6 address
   */
  public static int @Nullable [] ipv6(String input) {
    int[] address = new int[8];
    int length = input.length();
    int pointer = 0;
    int pieceIndex = 0;
    int compress = -1;
    if (pointer < length && input.charAt(pointer) == ':') {
      if (pointer + 1 >= length || input.charAt(pointer + 1) != ':') {
        return null;
      }
      pointer += 2;
      pieceIndex++;
      compress = pieceIndex;
    }
    while (pointer < length) {
      if (pieceIndex == 8) {
        return null;
      }
      if (input.charAt(pointer) == ':') {
        if (compress >= 0) {
          return null;
        }
        pointer++;
        pieceIndex++;
        compress = pieceIndex;
        continue;
      }
      int value = 0;
      int digits = 0;
      while (digits < 4 && pointer < length && hex(input.charAt(pointer)) >= 0) {
        value = value * 16 + hex(input.charAt(pointer));
        pointer++;
        digits++;
      }
      if (pointer < length && input.charAt(pointer) == '.') {
        if (digits == 0) {
          return null;
        }
        pointer -= digits;
        if (pieceIndex > 6) {
          return null;
        }
        int numbersSeen = 0;
        while (pointer < length) {
          int piece = -1;
          if (numbersSeen > 0) {
            if (input.charAt(pointer) == '.' && numbersSeen < 4) {
              pointer++;
            } else {
              return null;
            }
          }
          if (pointer >= length || !isDigit(input.charAt(pointer))) {
            return null;
          }
          while (pointer < length && isDigit(input.charAt(pointer))) {
            int number = input.charAt(pointer) - '0';
            if (piece < 0) {
              piece = number;
            } else if (piece == 0) {
              return null;
            } else {
              piece = piece * 10 + number;
            }
            if (piece > 255) {
              return null;
            }
            pointer++;
          }
          address[pieceIndex] = address[pieceIndex] * 0x100 + piece;
          numbersSeen++;
          if (numbersSeen == 2 || numbersSeen == 4) {
            pieceIndex++;
          }
        }
        if (numbersSeen != 4) {
          return null;
        }
        break;
      } else if (pointer < length && input.charAt(pointer) == ':') {
        pointer++;
        if (pointer >= length) {
          return null;
        }
      } else if (pointer < length) {
        return null;
      }
      address[pieceIndex] = value;
      pieceIndex++;
    }
    if (compress >= 0) {
      int swaps = pieceIndex - compress;
      pieceIndex = 7;
      while (pieceIndex != 0 && swaps > 0) {
        int other = compress + swaps - 1;
        int held = address[pieceIndex];
        address[pieceIndex] = address[other];
        address[other] = held;
        pieceIndex--;
        swaps--;
      }
    } else if (pieceIndex != 8) {
      return null;
    }
    return address;
  }

  private static boolean isDigit(char c) {
    return c >= '0' && c <= '9';
  }

  private static int hex(char c) {
    if (isDigit(c)) {
      return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
      return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
      return c - 'A' + 10;
    }
    return -1;
  }
}
