package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.util.HashSet;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

class PublicSuffixListTest {
  private static final Pattern RULE_SHAPE =
      Pattern.compile(
          "^!?(\\*\\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$");

  private static void assertPublicSuffixes(List<String> domains, boolean expected) {
    for (String domain : domains) {
      assertEquals(expected, PublicSuffixList.isPublicSuffix(domain), domain);
    }
  }

  private static String resource() throws IOException {
    try (var in = PublicSuffixList.class.getResourceAsStream("public-suffix-list.txt")) {
      return new String(
          java.util.Objects.requireNonNull(in).readAllBytes(),
          java.nio.charset.StandardCharsets.UTF_8);
    }
  }

  @Test
  void carriesTheTypeScriptSnapshot() throws IOException {
    String ts =
        Files.readString(
            Fixtures.repository().resolve("typescript/src/server/public-suffix/rules.ts"));
    Matcher rules = Pattern.compile("PUBLIC_SUFFIX_RULES =\\s*\"([^\"]*)\"").matcher(ts);
    assertTrue(rules.find(), "rules.ts holds PUBLIC_SUFFIX_RULES");
    String expectedRules = rules.group(1).replace("\\n", "\n");
    String body =
        resource()
            .lines()
            .filter(l -> !l.startsWith("#"))
            .reduce((a, b) -> a + "\n" + b)
            .orElse("");
    assertEquals(
        expectedRules,
        body,
        "the Java copy drifted from the TypeScript snapshot: run node scripts/public-suffix.ts");
    PublicSuffixList.ListInfo info = PublicSuffixList.info();
    for (String field :
        new String[] {
          "source: \"" + info.source() + "\"",
          "retrieved: \"" + info.retrieved() + "\"",
          "sha256: \"" + info.sha256() + "\"",
          "ruleCount: " + info.ruleCount() + ","
        }) {
      assertTrue(ts.contains(field), field);
    }
  }

  @Test
  void recordsWhereTheSnapshotCameFrom() throws IOException {
    PublicSuffixList.ListInfo info = PublicSuffixList.info();
    assertEquals("https://publicsuffix.org/list/public_suffix_list.dat", info.source());
    assertTrue(info.retrieved().matches("\\d{4}-\\d{2}-\\d{2}"));
    assertTrue(info.sha256().matches("[0-9a-f]{64}"));
    assertTrue(info.ruleCount() > 5000);
    List<String> rules = resource().lines().filter(l -> !l.startsWith("#")).toList();
    assertEquals(info.ruleCount(), rules.size());
    assertEquals(rules.size(), new HashSet<>(rules).size());
    assertEquals(List.of(), rules.stream().filter(r -> !RULE_SHAPE.matcher(r).matches()).toList());
    assertThrows(NullPointerException.class, () -> new PublicSuffixList.ListInfo(null, "", "", 0));
  }

  @Test
  void classifiesRegistrySuffixes() {
    assertPublicSuffixes(List.of("com", "net", "co.uk", "in-addr.arpa"), true);
    assertPublicSuffixes(List.of("example.com", "example.co.uk", "www.example.com"), false);
  }

  @Test
  void classifiesPlatformSuffixes() {
    assertPublicSuffixes(
        List.of(
            "deno.net",
            "vercel.app",
            "pages.dev",
            "github.io",
            "s3.amazonaws.com",
            "s3.us-east-1.amazonaws.com",
            "blob.core.windows.net",
            "eu-west-1.elasticbeanstalk.com",
            "deed.page",
            "ferrite.run",
            "threadedstack.dev",
            "uk.app",
            "usercontent.me"),
        true);
    assertPublicSuffixes(
        List.of("myorg.deno.net", "myuser.github.io", "mybucket.s3.amazonaws.com"), false);
  }

  @Test
  void appliesWildcardAndExceptionRules() {
    assertPublicSuffixes(
        List.of("ck", "foo.ck", "x.r.appspot.com", "tenant.loop32.app", "team.strw.app"), true);
    assertPublicSuffixes(
        List.of("x.foo.ck", "r.appspot.com", "app.tenant.loop32.app", "strw.app"), false);
    assertPublicSuffixes(List.of("www.ck", "anything.www.ck"), false);
  }

  @Test
  void treatsAnUnlistedTopLevelDomainAsASuffix() {
    assertPublicSuffixes(List.of("notarealtldanywhere"), true);
    assertPublicSuffixes(List.of("example.notarealtldanywhere"), false);
  }

  @Test
  void normalizesCaseTrailingDotsAndUnicode() {
    assertPublicSuffixes(List.of("CO.UK", "co.uk.", "Deno.NET."), true);
    assertPublicSuffixes(List.of("公司.cn", "xn--55qx5d.cn", "рф", "xn--p1ai"), true);
    assertPublicSuffixes(List.of("example.рф", "example.公司.cn"), false);
  }

  @Test
  void reportsAnUnusableHostAsASuffix() {
    assertPublicSuffixes(List.of("", ".", "a..b", ".example.com", "a\u0000\u00e9..b"), true);
    assertThrows(NullPointerException.class, () -> PublicSuffixList.isPublicSuffix(null));
  }

  /** conformance/vectors/redirect-uri.json, with the bundled list. */
  @TestFactory
  @SuppressWarnings("unchecked")
  Stream<DynamicTest> redirectUriVectorsWithTheBundledList() {
    return Fixtures.cases("redirect-uri.json", "cases").stream()
        .map(c ->
            DynamicTest.dynamicTest(
                (String) c.get("name"),
                () ->
                    assertEquals(
                        c.get("match"),
                        RedirectUris.match(
                            (List<String>) c.get("registered"),
                            (String) c.get("redirect_uri"),
                            (Boolean) c.get("public_suffix_list")
                                ? PublicSuffixList::isPublicSuffix
                                : null))));
  }
}
