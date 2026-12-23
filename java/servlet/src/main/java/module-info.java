/**
 * A Jakarta Servlet filter for the {@code com.udibo.oauth2} resource server: it authenticates each
 * request, writes refusals with their challenge, and hands the verified token to the application.
 * See the repository's {@code java/PORTING.md}.
 */
@SuppressWarnings("module")
module com.udibo.oauth2.servlet {
  requires transitive com.udibo.oauth2;
  requires transitive jakarta.servlet;
  requires static transitive com.udibo.oauth2.identity;
  requires static transitive org.jspecify;

  exports com.udibo.oauth2.servlet;
}
