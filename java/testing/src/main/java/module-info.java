/**
 * The testing kit for {@code com.udibo.oauth2}: the store contract suites as JUnit test interfaces
 * an application implements to check its own stores. The port of the TypeScript package's {@code
 * testing} entry point; see the repository's {@code java/PORTING.md}.
 */
@SuppressWarnings("module")
module com.udibo.oauth2.testing {
  requires transitive com.udibo.oauth2;
  requires transitive com.udibo.oauth2.identity;
  requires transitive org.junit.jupiter.api;
  requires static transitive org.jspecify;

  exports com.udibo.oauth2.testing;
  exports com.udibo.oauth2.testing.contract;
}
