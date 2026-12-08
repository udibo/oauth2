package com.udibo.oauth2.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Fixtures;
import com.udibo.oauth2.internal.Hosts;
import java.net.InetAddress;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

class PrivateNetworkTest {
  @TestFactory
  Stream<DynamicTest> privateAddressVector() {
    List<Map<String, Object>> cases = Fixtures.cases("private-address.json", "cases");
    return cases.stream()
        .map(c ->
            DynamicTest.dynamicTest(
                (String) c.get("name"),
                () -> {
                  String url = (String) c.get("url");
                  // The vector's URLs are http://<host>/; take the host as a WHATWG parser would.
                  String host = url.substring("http://".length(), url.length() - 1);
                  Hosts.Literal literal = assertInstanceOf(Hosts.Literal.class, Hosts.parse(host));
                  InetAddress expected = InetAddress.getByName((String) c.get("address"));
                  assertEquals(expected, literal.address(), url);
                  boolean expectPublic = (Boolean) c.get("public");
                  assertEquals(expectPublic, PrivateNetwork.isPublic(literal.address()), url);
                  assertEquals(!expectPublic, PrivateNetwork.isPrivateHost(host), url);
                  URI uri = URI.create(url);
                  if (uri.getHost() != null) {
                    assertEquals(!expectPublic, PrivateNetwork.isPrivateHost(uri.getHost()), url);
                  }
                }));
  }

  @Test
  void namesAreJudgedByTheirAddressesExceptLocalhost() {
    assertTrue(PrivateNetwork.isPrivateHost("localhost"));
    assertTrue(PrivateNetwork.isPrivateHost("LOCALHOST."));
    assertTrue(PrivateNetwork.isPrivateHost("api.localhost"));
    assertFalse(PrivateNetwork.isPrivateHost("example.com"));
    assertFalse(PrivateNetwork.isPrivateHost("notlocalhost"));
    assertFalse(PrivateNetwork.isPrivateHost("1.example"));
  }

  @Test
  void hostsNoUrlParserAcceptsArePrivate() {
    for (String host :
        new String[] {
          "",
          "[::1",
          "[]",
          "[::1::]",
          "[1:2:3:4:5:6:7:8:9]",
          "256.0.0.1",
          "1.2.3.4.5",
          "0x100000000",
          "1.2.3.256",
          "1.2.65536",
          "08.1.1.1",
          "0xg.1.1.1",
          "1..1",
          "a:b",
          "[1.2.3.4]",
          "[::1.2.3]",
          "[::1.2.3.4.5]",
          "[::01.2.3.4]",
          "[::256.1.1.1]",
          "[:1]",
          "[1:]",
          "[1:2:3:4:5:6:7:1.2.3.4]",
          "١.1.1.1"
        }) {
      assertTrue(PrivateNetwork.isPrivateHost(host), host);
    }
  }

  @Test
  void literalFormsNormalize() throws Exception {
    assertEquals(InetAddress.getByName("1.2.3.4"), literal("0x1.0x2.0x3.0x4"));
    assertEquals(InetAddress.getByName("0.0.0.0"), literal("0x"));
    assertEquals(InetAddress.getByName("1.0.0.2"), literal("1.2"));
    assertEquals(InetAddress.getByName("255.255.255.255"), literal("4294967295"));
    assertEquals(InetAddress.getByName("1:2:3:4:5:6:7:8"), literal("[1:2:3:4:5:6:7:8]"));
    assertEquals(InetAddress.getByName("1::8"), literal("[1::8]"));
    assertEquals(InetAddress.getByName("1:2:3:4:5:6:7:0"), literal("[1:2:3:4:5:6:7::]"));
    assertEquals(InetAddress.getByName("::102:304"), literal("[::1.2.3.4]"));
    assertEquals(InetAddress.getByName("1:2:3:4:5:6:102:304"), literal("[1:2:3:4:5:6:1.2.3.4]"));
    assertEquals(new Hosts.Name("a.example"), Hosts.parse("A.Example."));
  }

  @Test
  void ipv6PublicRangeEdges() throws Exception {
    assertTrue(PrivateNetwork.isPublic(InetAddress.getByName("2001:200::")));
    assertFalse(PrivateNetwork.isPublic(InetAddress.getByName("2001:1ff:ffff::")));
    assertFalse(PrivateNetwork.isPublic(InetAddress.getByName("4000::1")));
    assertFalse(PrivateNetwork.isPublic(InetAddress.getByName("::2")));
    assertTrue(PrivateNetwork.isPublic(InetAddress.getByName("2001:db9::1")));
  }

  private static InetAddress literal(String host) {
    return assertInstanceOf(Hosts.Literal.class, Hosts.parse(host)).address();
  }
}
