package com.udibo.oauth2.examples.apiservice;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.web.server.context.WebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;

/**
 * Calls each route of the running service with tokens a stand-in authorization server introspects.
 */
class ApiServiceTest {
  private static HttpServer authServer;
  private static ConfigurableApplicationContext service;
  private static String base;
  private static final HttpClient HTTP = HttpClient.newHttpClient();

  /** The tokens the stand-in authorization server knows, by value, with their scope. */
  private static final Map<String, String> TOKENS = Map.of("rw", "read write", "admin", "admin");

  @BeforeAll
  static void start() throws IOException {
    authServer = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    String issuer = "http://127.0.0.1:" + authServer.getAddress().getPort();
    authServer.createContext(
        "/.well-known/oauth-authorization-server",
        exchange ->
            reply(
                exchange,
                "{\"issuer\":\""
                    + issuer
                    + "\",\"token_endpoint\":\""
                    + issuer
                    + "/token\",\"introspection_endpoint\":\""
                    + issuer
                    + "/introspect\"}"));
    authServer.createContext("/introspect", ApiServiceTest::introspect);
    authServer.start();

    Map<String, String> env = new HashMap<>();
    env.put("PORT", "0");
    env.put("AUTH_SERVER_URL", issuer);
    service = ApiService.start(ApiServiceConfig.fromEnv(env::get));
    int port = ((WebServerApplicationContext) service).getWebServer().getPort();
    base = "http://127.0.0.1:" + port;
  }

  @AfterAll
  static void stop() {
    service.close();
    authServer.stop(0);
  }

  private static void introspect(HttpExchange exchange) throws IOException {
    String expected =
        "Basic "
            + Base64.getEncoder()
                .encodeToString("api-service:api-service-secret".getBytes(StandardCharsets.UTF_8));
    if (!expected.equals(exchange.getRequestHeaders().getFirst("Authorization"))) {
      exchange.sendResponseHeaders(401, -1);
      exchange.close();
      return;
    }
    String form = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
    String token = "";
    for (String pair : form.split("&", -1)) {
      if (pair.startsWith("token=")) {
        token = URLDecoder.decode(pair.substring(6), StandardCharsets.UTF_8);
      }
    }
    String scope = TOKENS.get(token);
    reply(
        exchange,
        scope == null
            ? "{\"active\":false}"
            : "{\"active\":true,\"token_type\":\"Bearer\",\"client_id\":\"caller\",\"sub\":\"u1\",\"scope\":\""
                + scope
                + "\",\"exp\":"
                + Instant.now().plusSeconds(600).getEpochSecond()
                + "}");
  }

  private static void reply(HttpExchange exchange, String json) throws IOException {
    byte[] body = json.getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().set("Content-Type", "application/json");
    exchange.sendResponseHeaders(200, body.length);
    exchange.getResponseBody().write(body);
    exchange.close();
  }

  private static HttpResponse<String> get(String path, String token) throws Exception {
    HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + path));
    if (!token.isEmpty()) {
      request.header("Authorization", "Bearer " + token);
    }
    return HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
  }

  @Test
  void thePublicRouteNeedsNoToken() throws Exception {
    HttpResponse<String> response = get("/api/public", "");
    assertEquals(200, response.statusCode());
    assertTrue(response.body().contains("anyone can read this"));
  }

  @Test
  void theOtherRoutesNeedAToken() throws Exception {
    for (String path : new String[] {"/api/private", "/api/write", "/api/admin"}) {
      HttpResponse<String> response = get(path, "");
      assertEquals(401, response.statusCode(), path);
      assertEquals(
          "Bearer realm=\"Service\"",
          response.headers().firstValue("WWW-Authenticate").orElseThrow());
    }
    HttpResponse<String> unknown = get("/api/private", "nope");
    assertEquals(401, unknown.statusCode());
    assertTrue(
        unknown.headers().firstValue("WWW-Authenticate").orElseThrow().contains("invalid_token"));
  }

  @Test
  void eachRouteChecksItsScope() throws Exception {
    HttpResponse<String> privateRoute = get("/api/private", "rw");
    assertEquals(200, privateRoute.statusCode());
    assertTrue(privateRoute.body().contains("\"client\":\"caller\""), privateRoute.body());
    assertTrue(privateRoute.body().contains("\"user\":\"u1\""), privateRoute.body());
    assertEquals(200, get("/api/write", "rw").statusCode());

    HttpResponse<String> admin = get("/api/admin", "rw");
    assertEquals(403, admin.statusCode());
    String challenge = admin.headers().firstValue("WWW-Authenticate").orElseThrow();
    assertTrue(challenge.contains("error=\"insufficient_scope\""), challenge);
    assertTrue(challenge.contains("scope=\"admin\""), challenge);
    assertEquals(200, get("/api/admin", "admin").statusCode());
    assertEquals(403, get("/api/write", "admin").statusCode());
  }

  @Test
  void configurationIsReadAndChecked() {
    ApiServiceConfig defaults = ApiServiceConfig.fromEnv(name -> null);
    assertEquals(8002, defaults.port());
    assertEquals("127.0.0.1", defaults.host());
    assertEquals("http://127.0.0.1:9000", defaults.authServerUrl());
    assertEquals("api-service", defaults.clientId());
    for (Map<String, String> bad :
        java.util.List.of(
            Map.of("PORT", "http"),
            Map.of("PORT", "70000"),
            Map.of("HOST", "localhost"),
            Map.of("HOST", "999.1.1.1"),
            Map.of("AUTH_SERVER_URL", "/relative"),
            Map.of("AUTH_SERVER_URL", "http://bad host"),
            Map.of("CLIENT_SECRET", ""))) {
      assertThrows(
          IllegalArgumentException.class, () -> ApiServiceConfig.fromEnv(bad::get), bad.toString());
    }
    assertEquals("::1", ApiServiceConfig.fromEnv(Map.of("HOST", "::1")::get).host());
  }
}
