import com.udibo.oauth2.*;
import java.util.*;

class Lab {
  static Scanner in = new Scanner(System.in);

  static String ask(String url) {
    System.out.println(url);
    return in.nextLine();
  }

  static String login(DirectClient c, ClientSession s, String n, String scope) throws Exception {
    var b =
        AuthorizeOptions.builder("http://127.0.0.1:9100/cb")
            .scope(Scope.parse(scope));
    if (n.equals("op")) b.param("prompt", "consent");
    s.callback(ask(s.authorize(b.build())));
    var t = s.token();
    assert c.verifyIdToken(t, null).get("sub").equals(c.userInfo(t, null).get("sub"));
    System.err.println("signed login userinfo OK");
    return t.idToken().expose().split("[.]")[0];
  }

  public static void main(String[] args) throws Exception {
    var n = args[0];
    var b =
        DirectClient.builder("lab")
            .issuer(args[1])
            .clientSecret(Secret.of("lab-secret"))
            .allowPrivateNetwork(true)
            .allowLoopbackHttp(true);
    if (n.equals("hydra"))
      b.endpoint("introspection_endpoint", "http://127.0.0.1:4445/admin/oauth2/introspect");
    var c = b.build();
    c.discover();
    var s = c.newSession();
    var kid = login(c, s, n, args[2]);
    for (int i = 0; i < 2; i++) {
      var a = s.token().refreshToken();
      assert !a.matches(s.refresh(null).refreshToken());
    }
    System.err.println("refresh OK");
    var r =
        IntrospectionTokenReader.<Client, User>builder(c)
            .client(d -> () -> "lab")
            .user(d -> () -> (String) d.get("sub"))
            .build();
    assert r.getToken(s.token().accessToken().expose()) != null && r.getToken("invalid") == null;
    System.err.println("API OK");
    assert ask("api " + n + " " + s.token().accessToken().expose()).equals("ok");
    var end = c.endSessionUrl("http://127.0.0.1:9100/done", s.token().idToken());
    try {
      s.logout();
    } catch (UpstreamOAuth2Exception ex) {
      if (c.discover().containsKey("revocation_endpoint") || s.token() != null) throw ex;
      System.err.println("Local logout cleared tokens, revocation endpoint absent");
    }
    assert ask(end).endsWith("/done");
    System.err.println("server logout OK");
    if (args[3].equals("switch")) {
      assert s.token() == null;
      return;
    }
    ask("rotate " + n);
    assert !kid.equals(login(c, s, n, args[2]));
    System.err.println("keys OK");
  }
}
