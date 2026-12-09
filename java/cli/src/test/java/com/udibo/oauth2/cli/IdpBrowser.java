package com.udibo.oauth2.cli;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.SigningAlgorithm;
import com.udibo.oauth2.SigningKey;
import com.udibo.oauth2.StaticSigningKeyProvider;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.internal.Json;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/** Drives a {@link DevIdentityProvider} in process, keeping cookies like a browser. */
final class IdpBrowser {
  static final String ORIGIN = "http://localhost:9400";
  static final String ADMIN_TOKEN = "admin-token-0123456789";
  static final String VERIFIER = "dBjftJeZ4CVP-mJrjXEgrw-cMZ6fX1AxVvoU6nIJhD0";
  static final String CHALLENGE = "AwM6mQ7xX5DyFiZx2XMYKgW20JO4sI9eVxPLaI4O-lk";
  static final String REDIRECT = "http://localhost:3000/callback";
  private static final SigningKey ES256 = SigningKey.generate(SigningAlgorithm.ES256);

  final DevIdentityProvider idp;
  final Map<String, String> cookies = new LinkedHashMap<>();

  IdpBrowser(DevIdentityProvider idp) {
    this.idp = idp;
  }

  static DevIdentityProvider provider(IdpConfig config, Clock clock, boolean quickSignIn) {
    return provider(config, clock, quickSignIn, Set.of("localhost:9400"), List.of(ES256));
  }

  static DevIdentityProvider provider(
      IdpConfig config,
      Clock clock,
      boolean quickSignIn,
      @Nullable Set<String> hosts,
      List<SigningKey> keys) {
    try {
      StaticSigningKeyProvider provider = new StaticSigningKeyProvider(keys);
      DevIdentityProvider.assertClientsCanBeSigned(config, provider);
      return new DevIdentityProvider(
          config, provider, ORIGIN, Secret.of(ADMIN_TOKEN), clock, quickSignIn, hosts);
    } catch (CommandException e) {
      throw new IllegalStateException(e);
    }
  }

  static IdpBrowser of(IdpConfig config, Clock clock) {
    return new IdpBrowser(provider(config, clock, true));
  }

  static IdpBrowser of(IdpConfig config) {
    return of(config, Clock.systemUTC());
  }

  static IdpBrowser demo() {
    return of(IdpConfig.defaults());
  }

  HttpResponse send(HttpRequest.Builder builder) {
    builder.header("host", "localhost:9400");
    if (!cookies.isEmpty()) {
      StringBuilder header = new StringBuilder();
      for (Map.Entry<String, String> cookie : cookies.entrySet()) {
        if (header.length() > 0) {
          header.append("; ");
        }
        header.append(cookie.getKey()).append('=').append(cookie.getValue());
      }
      builder.header("cookie", header.toString());
    }
    HttpResponse response;
    try {
      response = idp.handle(builder.build());
    } catch (InterruptedException e) {
      throw new IllegalStateException(e);
    }
    for (String setCookie : response.headers().all("set-cookie")) {
      String pair = setCookie.split(";", 2)[0];
      int eq = pair.indexOf('=');
      String name = pair.substring(0, eq);
      String value = pair.substring(eq + 1);
      if (value.isEmpty() || setCookie.contains("Max-Age=0")) {
        cookies.remove(name);
      } else {
        cookies.put(name, value);
      }
    }
    return response;
  }

  /** Sends a request as built, with no Host header or cookies added. */
  HttpResponse idpHandle(HttpRequest.Builder builder) {
    try {
      return idp.handle(builder.build());
    } catch (InterruptedException e) {
      throw new IllegalStateException(e);
    }
  }

  HttpResponse get(String pathAndQuery, String... headers) {
    HttpRequest.Builder builder = HttpRequest.builder("GET", URI.create(ORIGIN + pathAndQuery));
    for (int i = 0; i < headers.length; i += 2) {
      builder.header(headers[i], headers[i + 1]);
    }
    return send(builder);
  }

  HttpResponse post(String path, String contentType, String body, String... headers) {
    HttpRequest.Builder builder =
        HttpRequest.builder("POST", URI.create(ORIGIN + path))
            .header("content-type", contentType)
            .body(body);
    for (int i = 0; i < headers.length; i += 2) {
      builder.header(headers[i], headers[i + 1]);
    }
    return send(builder);
  }

  HttpResponse form(String path, String... namesAndValues) {
    return post(path, "application/x-www-form-urlencoded", encode(namesAndValues));
  }

  HttpResponse admin(String path, @Nullable Object body) {
    return post(
        path,
        "application/json",
        body == null ? "{}" : Json.write(body),
        "x-admin-token",
        ADMIN_TOKEN);
  }

  static String encode(String... namesAndValues) {
    StringBuilder out = new StringBuilder();
    for (int i = 0; i < namesAndValues.length; i += 2) {
      if (out.length() > 0) {
        out.append('&');
      }
      out.append(URLEncoder.encode(namesAndValues[i], StandardCharsets.UTF_8))
          .append('=')
          .append(URLEncoder.encode(namesAndValues[i + 1], StandardCharsets.UTF_8));
    }
    return out.toString();
  }

  static String authorizePath(String clientId, String... extra) {
    Map<String, String> params = new LinkedHashMap<>();
    params.put("response_type", "code");
    params.put("client_id", clientId);
    params.put("redirect_uri", REDIRECT);
    params.put("scope", "openid profile email");
    params.put("state", "st");
    params.put("nonce", "n1");
    params.put("code_challenge", CHALLENGE);
    params.put("code_challenge_method", "S256");
    for (int i = 0; i < extra.length; i += 2) {
      params.put(extra[i], extra[i + 1]);
    }
    String[] pairs = new String[params.size() * 2];
    int i = 0;
    for (Map.Entry<String, String> param : params.entrySet()) {
      pairs[i++] = param.getKey();
      pairs[i++] = param.getValue();
    }
    return "/authorize?" + encode(pairs);
  }

  static String hidden(HttpResponse page, String name) {
    Matcher matcher =
        Pattern.compile("name=\"" + Pattern.quote(name) + "\" value=\"([^\"]*)\"")
            .matcher(page.bodyText());
    if (!matcher.find()) {
      throw new AssertionError("no hidden " + name + " in " + page.bodyText());
    }
    return matcher.group(1).replace("&amp;", "&").replace("&quot;", "\"");
  }

  static String location(HttpResponse response) {
    return response.headers().first("location").orElseThrow();
  }

  static @Nullable String param(String uri, String name) {
    String query = URI.create(uri).getRawQuery();
    if (query == null) {
      return null;
    }
    for (String pair : query.split("&", -1)) {
      int eq = pair.indexOf('=');
      String key = eq == -1 ? pair : pair.substring(0, eq);
      if (URLDecoder.decode(key, StandardCharsets.UTF_8).equals(name)) {
        return eq == -1 ? "" : URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
      }
    }
    return null;
  }

  /** Signs in with a password from the page an authorize request answered, and follows back. */
  HttpResponse signIn(HttpResponse loginPage, String username, String password) {
    return form(
        "/login",
        "return_to",
        hidden(loginPage, "return_to"),
        "form_token",
        hidden(loginPage, "form_token"),
        "username",
        username,
        "password",
        password);
  }

  /** Runs authorize, signs in alice with her password, and answers the callback URI. */
  String code(String clientId, String... extra) {
    HttpResponse page = get(authorizePath(clientId, extra));
    if (page.status() == 302) {
      return location(page);
    }
    HttpResponse signedIn = signIn(page, "alice@example.com", "password");
    HttpResponse back = get(location(signedIn));
    return location(back);
  }

  Map<String, @Nullable Object> exchange(String clientId, @Nullable String secret, String code) {
    StringBuilder body =
        new StringBuilder(
            encode(
                "grant_type",
                "authorization_code",
                "client_id",
                clientId,
                "code",
                code,
                "redirect_uri",
                REDIRECT,
                "code_verifier",
                VERIFIER));
    if (secret != null) {
      body.append('&').append(encode("client_secret", secret));
    }
    HttpResponse response = post("/token", "application/x-www-form-urlencoded", body.toString());
    return Json.parseObject(response.body());
  }
}
