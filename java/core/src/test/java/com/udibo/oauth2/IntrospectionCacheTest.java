package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpResponse;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

/** An introspection answer is reused only when asked, and only for its window. */
class IntrospectionCacheTest {
  record App(String id) implements Client {}

  record Member(String id) implements User {}

  private static final String AS = "https://as.example";
  private static final long NOW = 1_767_225_600L;
  private static final String INACTIVE = "{\"active\":false}";

  private final AtomicInteger calls = new AtomicInteger();
  private final AtomicLong nanos = new AtomicLong();
  private Instant wall = Instant.ofEpochSecond(NOW);
  private String answer = active("\"exp\":" + (NOW + 3600));

  private final Clock clock =
      new Clock() {
        @Override
        public ZoneId getZone() {
          return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
          return this;
        }

        @Override
        public Instant instant() {
          return wall;
        }
      };

  private static String active(String members) {
    return "{\"active\":true,\"token_type\":\"Bearer\",\"client_id\":\"app\"," + members + "}";
  }

  private IntrospectionTokenReader.Builder<App, Member> builder() {
    DirectClient client =
        DirectClient.builder("rs")
            .clientSecret(Secret.of("rs-secret"))
            .issuer(AS)
            .endpoint("token_endpoint", AS + "/token")
            .endpoint("introspection_endpoint", AS + "/introspect")
            .clock(clock)
            .transport((request, limits) -> {
              calls.incrementAndGet();
              return HttpResponse.of(
                  200, HttpHeaders.of("Content-Type", "application/json"), answer);
            })
            .build();
    return IntrospectionTokenReader.<App, Member>builder(client)
        .client(c -> new App((String) c.get("client_id")))
        .nanoTime(nanos::get);
  }

  private void expect(
      IntrospectionTokenReader<App, Member> reader, String token, boolean active, int total)
      throws Exception {
    assertEquals(active, reader.getToken(token) != null);
    assertEquals(total, calls.get());
  }

  @Test
  void introspectsEveryRequestByDefault() throws Exception {
    IntrospectionTokenReader<App, Member> reader = builder().build();
    expect(reader, "a", true, 1);
    answer = INACTIVE;
    expect(reader, "a", false, 2);
  }

  @Test
  void reusesAnActiveAnswerUntilTheWallClockWindowEnds() throws Exception {
    IntrospectionTokenReader<App, Member> reader =
        builder().cacheTtl(Duration.ofMinutes(1)).build();
    expect(reader, "a", true, 1);
    answer = INACTIVE;
    wall = wall.plusMillis(59_999);
    expect(reader, "a", true, 1);
    expect(reader, "b", false, 2);
    wall = wall.plusMillis(1);
    expect(reader, "a", false, 3);
    expect(reader, "a", false, 4);
  }

  @Test
  void theWindowEndsWhenOnlyTheMonotonicClockAdvances() throws Exception {
    IntrospectionTokenReader<App, Member> reader =
        builder().cacheTtl(Duration.ofMinutes(1)).build();
    expect(reader, "a", true, 1);
    wall = wall.minusSeconds(500);
    nanos.addAndGet(Duration.ofMinutes(1).toNanos() - 1);
    expect(reader, "a", true, 1);
    nanos.incrementAndGet();
    expect(reader, "a", true, 2);
  }

  @Test
  void aReusedAnswerNeverOutlivesTheToken() throws Exception {
    IntrospectionTokenReader<App, Member> reader =
        builder().cacheTtl(Duration.ofMinutes(1)).build();
    answer = active("\"exp\":" + (NOW + 10));
    expect(reader, "a", true, 1);
    wall = wall.plusSeconds(9);
    expect(reader, "a", true, 1);
    wall = wall.plusSeconds(1);
    expect(reader, "a", false, 2);
    expect(reader, "a", false, 3);
    answer = active("\"exp\":\"soon\"");
    expect(reader, "a", false, 4);
    expect(reader, "a", false, 5);
    answer = active("\"scope\":\"read\"");
    expect(reader, "a", true, 6);
    expect(reader, "a", true, 6);
  }

  @Test
  void projectsAReusedAnswerAgain() throws Exception {
    AtomicInteger projected = new AtomicInteger();
    IntrospectionTokenReader<App, Member> reader =
        builder()
            .cacheTtl(Duration.ofMinutes(1))
            .client(c -> projected.incrementAndGet() == 1 ? new App("app") : null)
            .build();
    expect(reader, "a", true, 1);
    expect(reader, "a", false, 1);
  }

  @Test
  void dropsTheOldestAnswerFirst() throws Exception {
    IntrospectionTokenReader<App, Member> reader =
        builder().cacheTtl(Duration.ofMinutes(1)).cacheMaxEntries(2).build();
    int total = 0;
    for (String token : List.of("a", "b", "c")) {
      expect(reader, token, true, ++total);
    }
    expect(reader, "b", true, 3);
    expect(reader, "c", true, 3);
    expect(reader, "a", true, 4);
    expect(reader, "b", true, 5);
  }

  @Test
  void checksTheCacheLimits() {
    assertThrows(IllegalArgumentException.class, () -> builder().cacheTtl(Duration.ofNanos(-1)));
    assertThrows(
        IllegalArgumentException.class,
        () -> builder().cacheTtl(IntrospectionTokenReader.MAX_CACHE_TTL.plusNanos(1)));
    assertThrows(IllegalArgumentException.class, () -> builder().cacheMaxEntries(0));
  }
}
