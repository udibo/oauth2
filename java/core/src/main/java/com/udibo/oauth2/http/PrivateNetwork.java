package com.udibo.oauth2.http;

import com.udibo.oauth2.internal.Hosts;
import java.net.Inet4Address;
import java.net.InetAddress;

/**
 * The private-network rule ({@code conformance/vectors/private-address.json}): which addresses an
 * outbound request may connect to when private networks are refused.
 *
 * <p>A public address is one that is routable on the Internet: not loopback, private (RFC 1918),
 * shared (RFC 6598), link-local, unique-local, multicast, unspecified, documentation, benchmarking,
 * 6to4 or another special-purpose range. An IPv4-mapped or NAT64 ({@code 64:ff9b::/96}) IPv6
 * address is judged by the IPv4 address it carries. A name is judged on every address it resolves
 * to, and only the checked address may then be dialed, so a name that changes its answer between
 * the check and the connect cannot reach a private address.
 */
public final class PrivateNetwork {
  private PrivateNetwork() {}

  /**
   * Whether an address is publicly routable.
   *
   * @param address the address
   * @return {@code true} when a request that refuses private networks may connect to it
   */
  public static boolean isPublic(InetAddress address) {
    byte[] bytes = address.getAddress();
    if (address instanceof Inet4Address) {
      return isPublicV4(bytes, 0);
    }
    int[] s = new int[8];
    for (int i = 0; i < 8; i++) {
      s[i] = ((bytes[2 * i] & 0xff) << 8) | (bytes[2 * i + 1] & 0xff);
    }
    boolean zeroPrefix = s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0;
    if (zeroPrefix && s[5] == 0xffff) {
      return isPublicV4(bytes, 12);
    }
    if (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0) {
      return isPublicV4(bytes, 12);
    }
    boolean globalUnicast = (s[0] & 0xe000) == 0x2000;
    return globalUnicast
        && s[0] != 0x2002
        && !(s[0] == 0x2001 && (s[1] < 0x0200 || s[1] == 0x0db8))
        && !(s[0] == 0x3fff && s[1] < 0x1000);
  }

  /**
   * Whether a URL host is on a private network without resolving it: {@code localhost}, a name
   * under {@code .localhost}, an IP literal (in any WHATWG form, such as {@code 0x7f.1}) that is
   * not public, or a host no URL parser accepts. Any other name counts as public here; a transport
   * that refuses private networks still checks the addresses it resolves to.
   *
   * @param host the host as {@code java.net.URI#getHost} gives it, an IPv6 literal in brackets
   * @return {@code true} when the host is certainly private or invalid
   */
  public static boolean isPrivateHost(String host) {
    return switch (Hosts.parse(host)) {
      case Hosts.Literal literal -> !isPublic(literal.address());
      case Hosts.Name name -> name.name().equals("localhost") || name.name().endsWith(".localhost");
      case Hosts.Invalid invalid -> true;
    };
  }

  private static boolean isPublicV4(byte[] bytes, int offset) {
    int a = bytes[offset] & 0xff;
    int b = bytes[offset + 1] & 0xff;
    int c = bytes[offset + 2] & 0xff;
    return !(a == 0
        || a == 10
        || a == 127
        || (a == 100 && b >= 64 && b < 128)
        || (a == 169 && b == 254)
        || (a == 172 && b >= 16 && b < 32)
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224);
  }
}
