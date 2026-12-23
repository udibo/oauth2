package com.udibo.oauth2.examples.ownauth;

import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.servlet.ServletExchange;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The home page, and the authorization server's metadata at the issuer's root, where RFC 8414
 * discovery looks for it; the other endpoints sit below {@code /oauth2}.
 */
@RestController
class HomeController {
  private static final String HOME = load();

  private final AuthorizationServer<DemoClient, DemoUser, Services> server;

  HomeController(AuthorizationServer<DemoClient, DemoUser, Services> server) {
    this.server = server;
  }

  private static String load() {
    try (InputStream in = HomeController.class.getResourceAsStream("/ownauth/home.html")) {
      if (in == null) {
        throw new IllegalStateException("home.html is missing");
      }
      return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  @GetMapping("/")
  ResponseEntity<String> home() {
    return Web.page(HttpStatus.OK, HOME);
  }

  @GetMapping("/.well-known/oauth-authorization-server")
  void metadata(HttpServletRequest request, HttpServletResponse response)
      throws IOException, InterruptedException {
    ServletExchange.write(
        server.handleMetadataRequest(ServletExchange.request(request, false, 0)), response, false);
  }
}
