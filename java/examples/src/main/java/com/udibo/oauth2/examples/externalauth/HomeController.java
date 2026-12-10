package com.udibo.oauth2.examples.externalauth;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** The home page. Sign-in and consent live at the identity provider, so it is the only page. */
@RestController
class HomeController {
  private static final String HOME = load();

  private static String load() {
    try (InputStream in = HomeController.class.getResourceAsStream("/externalauth/home.html")) {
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
    return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body(HOME);
  }
}
