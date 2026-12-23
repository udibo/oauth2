package com.udibo.oauth2.docs;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Path;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.xpath.XPathFactory;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** The Project URL shown on Maven Central is distinct from its Source Control link. */
class PublicationTest {
  private static final String REPOSITORY = "https://github.com/udibo/oauth2";

  @ParameterizedTest
  @CsvSource({
    "core, udibo-oauth2, ''",
    "bom, udibo-oauth2-bom, #install",
    "servlet, udibo-oauth2-servlet, /guides/protect-an-api#without-spring",
    "spring-boot-starter, udibo-oauth2-spring-boot-starter, /guides/protect-an-api#with-spring-boot",
    "identity, udibo-oauth2-identity, /guides/add-login",
    "testing, udibo-oauth2-testing, /guides/testing",
    "cli, udibo-oauth2-cli, /guides/run-a-local-identity-provider"
  })
  void projectLinksToItsGuide(String module, String artifact, String guide) throws Exception {
    Path pom =
        Path.of(
            System.getProperty("udibo.repository.dir"),
            "java",
            module,
            "build/publications/maven/pom-default.xml");
    var factory = DocumentBuilderFactory.newDefaultInstance();
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    var project = factory.newDocumentBuilder().parse(pom.toFile()).getDocumentElement();
    var path = XPathFactory.newDefaultInstance().newXPath();
    assertEquals("com.udibo", path.evaluate("groupId", project));
    assertEquals(artifact, path.evaluate("artifactId", project));
    assertEquals(System.getProperty("docs.version"), path.evaluate("version", project));
    assertEquals(REPOSITORY, path.evaluate("scm/url", project));
    assertEquals(REPOSITORY + "/issues", path.evaluate("issueManagement/url", project));
    assertEquals("MIT", path.evaluate("licenses/license/name", project));
    assertEquals(REPOSITORY + "/blob/main/LICENSE", path.evaluate("licenses/license/url", project));
    assertEquals("https://www.udibo.com/docs/oauth2/java" + guide, path.evaluate("url", project));
  }
}
