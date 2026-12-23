package com.udibo.oauth2.identity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.HttpTransportException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class BreachedPasswordValidatorTest {
  // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
  private static final Secret PASSWORD = Secret.of("password");
  private static final String SUFFIX = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

  private static final class Recorder implements HttpTransport {
    final List<HttpRequest> requests = new ArrayList<>();
    final List<HttpLimits> limits = new ArrayList<>();
    final int status;
    final String body;
    final @Nullable Exception failure;

    Recorder(int status, String body) {
      this.status = status;
      this.body = body;
      this.failure = null;
    }

    Recorder(Exception failure) {
      this.status = 0;
      this.body = "";
      this.failure = failure;
    }

    @Override
    public HttpResponse send(HttpRequest request, HttpLimits limits) throws Exception {
      requests.add(request);
      this.limits.add(limits);
      if (failure != null) {
        throw failure;
      }
      return HttpResponse.of(status, HttpHeaders.EMPTY, body);
    }
  }

  @Test
  void sha1HexIsUppercase() {
    assertEquals(
        "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8", BreachedPasswordValidator.sha1Hex("password"));
  }

  @Test
  void refusesAPasswordWhoseSuffixIsInTheRange() throws Exception {
    Recorder transport =
        new Recorder(200, "0000000000000000000000000000000000A:1\r\n" + SUFFIX + ":42\r\n");
    BreachedPasswordValidator validator =
        BreachedPasswordValidator.builder().transport(transport).build();
    assertEquals(BreachedPasswordValidator.BREACHED_MESSAGE, validator.check(PASSWORD));
    HttpRequest request = transport.requests.get(0);
    assertEquals("GET", request.method());
    assertEquals("https://api.pwnedpasswords.com/range/5BAA6", request.uri().toString());
    assertEquals(Optional.of("true"), request.headers().first("Add-Padding"));
    assertEquals(new HttpLimits(Duration.ofSeconds(3), 1024 * 1024), transport.limits.get(0));
  }

  @Test
  void allowsAPasswordNotInTheRange() throws Exception {
    Recorder transport =
        new Recorder(
            200, "0000000000000000000000000000000000A:1\n" + SUFFIX + "\n" + SUFFIX + ":\n\n");
    assertNull(BreachedPasswordValidator.builder().transport(transport).build().check(PASSWORD));
  }

  @Test
  void honorsTheThreshold() throws Exception {
    Recorder transport = new Recorder(200, SUFFIX + ":3");
    assertNull(
        BreachedPasswordValidator.builder()
            .transport(transport)
            .threshold(4)
            .build()
            .check(PASSWORD));
    assertEquals(
        BreachedPasswordValidator.BREACHED_MESSAGE,
        BreachedPasswordValidator.builder()
            .transport(transport)
            .threshold(3)
            .build()
            .check(PASSWORD));
    assertNull(
        BreachedPasswordValidator.builder()
            .transport(new Recorder(200, SUFFIX + ":lots"))
            .build()
            .check(PASSWORD));
  }

  @Test
  void failsOpenByDefaultAndClosedWhenConfigured() throws Exception {
    Recorder down =
        new Recorder(new HttpTransportException(HttpTransportException.Kind.FAILED, "reset"));
    assertNull(BreachedPasswordValidator.builder().transport(down).build().check(PASSWORD));
    assertEquals(
        BreachedPasswordValidator.UNAVAILABLE_MESSAGE,
        BreachedPasswordValidator.builder()
            .transport(down)
            .failOpen(false)
            .build()
            .check(PASSWORD));
  }

  @Test
  void reportsFailuresAsCheckUnavailable() throws Exception {
    List<IdentityEvent> events = new ArrayList<>();
    IdentityEventHook hook = events::add;
    BreachedPasswordValidator.builder()
        .transport(new Recorder(503, "busy"))
        .onEvent(hook)
        .build()
        .check(PASSWORD);
    BreachedPasswordValidator.builder()
        .transport(
            new Recorder(
                new HttpTransportException(HttpTransportException.Kind.TIMEOUT, "timed out")))
        .onEvent(hook)
        .failOpen(false)
        .build()
        .check(PASSWORD);
    BreachedPasswordValidator.builder()
        .transport(new Recorder(new IllegalStateException()))
        .onEvent(hook)
        .build()
        .check(PASSWORD);
    assertEquals(
        List.of(
            new IdentityEvent.PasswordPolicyCheckUnavailable(
                "breached_password", true, "range API responded 503"),
            new IdentityEvent.PasswordPolicyCheckUnavailable(
                "breached_password", false, "timed out"),
            new IdentityEvent.PasswordPolicyCheckUnavailable(
                "breached_password", true, "java.lang.IllegalStateException")),
        events);
    assertEquals("password_policy.check_unavailable", events.get(0).type());
  }

  @Test
  void emitsNothingWhenTheLookupSucceeds() throws Exception {
    List<IdentityEvent> events = new ArrayList<>();
    BreachedPasswordValidator.builder()
        .transport(new Recorder(200, ""))
        .onEvent(events::add)
        .build()
        .check(PASSWORD);
    assertTrue(events.isEmpty());
  }

  @Test
  void keepsTheDecisionWhenTheHookThrows() throws Exception {
    BreachedPasswordValidator validator =
        BreachedPasswordValidator.builder()
            .transport(new Recorder(500, ""))
            .failOpen(false)
            .onEvent(event -> {
              throw new IllegalStateException("audit down");
            })
            .build();
    assertEquals(BreachedPasswordValidator.UNAVAILABLE_MESSAGE, validator.check(PASSWORD));
  }

  @Test
  void treatsAnOversizedResponseAsUnavailable() throws Exception {
    Recorder big =
        new Recorder(
            new HttpTransportException(
                HttpTransportException.Kind.RESPONSE_TOO_LARGE, "too large"));
    BreachedPasswordValidator validator =
        BreachedPasswordValidator.builder()
            .transport(big)
            .maxResponseBytes(10)
            .timeout(Duration.ofMillis(500))
            .baseUrl("https://hibp.test/r/")
            .failOpen(false)
            .build();
    assertEquals(BreachedPasswordValidator.UNAVAILABLE_MESSAGE, validator.check(PASSWORD));
    assertEquals(new HttpLimits(Duration.ofMillis(500), 10), big.limits.get(0));
    assertEquals("https://hibp.test/r/5BAA6", big.requests.get(0).uri().toString());
  }

  @Test
  void rethrowsInterruption() {
    BreachedPasswordValidator validator =
        BreachedPasswordValidator.builder()
            .transport(new Recorder(new InterruptedException()))
            .build();
    assertThrows(InterruptedException.class, () -> validator.check(PASSWORD));
  }

  @Test
  void refusesBadOptions() {
    BreachedPasswordValidator.Builder builder = BreachedPasswordValidator.builder();
    assertThrows(IllegalArgumentException.class, () -> builder.maxResponseBytes(0));
    assertThrows(IllegalArgumentException.class, () -> builder.threshold(0));
    assertThrows(IllegalArgumentException.class, () -> builder.timeout(Duration.ZERO));
    assertThrows(IllegalArgumentException.class, () -> builder.timeout(Duration.ofSeconds(-1)));
  }

  @Test
  void defaultsToTheSocketTransport() {
    assertNotNull(BreachedPasswordValidator.create());
    assertInstanceOf(PasswordValidator.class, BreachedPasswordValidator.create());
  }
}
