/**
 * Identity for {@code com.udibo.oauth2}: sign-in identifiers, identity errors, and (as they land)
 * accounts, sessions, lockout, rate limits, one-time codes and MFA. See the repository's {@code
 * java/PORTING.md}.
 */
@SuppressWarnings("module")
module com.udibo.oauth2.identity {
  requires transitive com.udibo.oauth2;
  requires static transitive org.jspecify;
  requires org.bouncycastle.provider;

  exports com.udibo.oauth2.identity;
  exports com.udibo.oauth2.identity.external;
}
