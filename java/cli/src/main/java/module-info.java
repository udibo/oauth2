/**
 * The {@code udibo-oauth2} command line: the one-off operator commands a deployment needs, so
 * generating key material never means pasting a scratch script into a terminal. See {@link
 * com.udibo.oauth2.cli.Cli}.
 */
@SuppressWarnings("module")
module com.udibo.oauth2.cli {
  requires com.udibo.oauth2;
  requires com.udibo.oauth2.testing;
  requires jdk.httpserver;
  requires static org.jspecify;

  exports com.udibo.oauth2.cli;
}
