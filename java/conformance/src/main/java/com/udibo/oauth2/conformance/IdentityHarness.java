package com.udibo.oauth2.conformance;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.udibo.oauth2.identity.CodeDeliveryMessage;
import com.udibo.oauth2.identity.DefaultAccountLockout;
import com.udibo.oauth2.identity.DefaultRateLimiter;
import com.udibo.oauth2.identity.DeliveryHooks;
import com.udibo.oauth2.identity.DeliveryMessage;
import com.udibo.oauth2.identity.EmailOtpService;
import com.udibo.oauth2.identity.IdentityErrorCode;
import com.udibo.oauth2.identity.IdentityEvent;
import com.udibo.oauth2.identity.IdentityException;
import com.udibo.oauth2.identity.IdentityRateLimiters;
import com.udibo.oauth2.identity.IdentityService;
import com.udibo.oauth2.identity.MemoryRateLimitStore;
import com.udibo.oauth2.identity.MfaService;
import com.udibo.oauth2.identity.PasswordIdentityService;
import com.udibo.oauth2.identity.Pbkdf2Verifier;
import com.udibo.oauth2.identity.ProtectionMode;
import com.udibo.oauth2.identity.RateLimitStore;
import com.udibo.oauth2.identity.TokenFlowService;
import com.udibo.oauth2.identity.TotpAlgorithm;
import com.udibo.oauth2.identity.TotpParams;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.testing.MemoryLockoutStore;
import com.udibo.oauth2.testing.MemoryMfaStore;
import com.udibo.oauth2.testing.MemoryOtpStore;
import com.udibo.oauth2.testing.MemoryTokenFlowStore;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.lang.reflect.RecordComponent;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * The Java identity harness for the language-neutral conformance suite, behind the identity control
 * API {@code conformance/HARNESS.md} defines. Run it with {@code bin/identity-harness}; it prints
 * {@code Listening on <url>}.
 *
 * <p>The adapter only renames and serialises: every op calls the public export {@code
 * conformance/identity-ops.yaml} names, with no defaults, retries or error conversion beyond
 * answering a non-identity error as {@code unexpected}.
 */
public final class IdentityHarness {
  static final long START_MS = 1_000_000_000_000L;
  private static final String UNBOUNDED = "unbounded";
  private static final Duration LARGEST = Duration.ofSeconds(Long.MAX_VALUE, 999_999_999);

  /** The store methods the harness wraps ({@code identity-ops.yaml}, {@code fault_points}). */
  static final List<String> FAULT_POINTS =
      List.of(
          "users.create",
          "users.find_by_identifier",
          "users.find_by_email",
          "users.email_of",
          "users.get_credential",
          "users.set_credential",
          "users.replace_credential",
          "users.reset_credential",
          "users.mark_email_verified",
          "users.get_legacy_credential",
          "users.clear_legacy_credential",
          "lockout_store.get",
          "lockout_store.increment",
          "lockout_store.lock",
          "lockout_store.release",
          "lockout_store.clear",
          "rate_store.increment",
          "rate_store.reset",
          "token_store.save",
          "token_store.get",
          "token_store.mark_consumed",
          "token_store.delete_by_subject",
          "token_store.replace_pending",
          "otp_store.create",
          "otp_store.find_active",
          "otp_store.record_attempt",
          "otp_store.consume",
          "otp_store.invalidate_by_id",
          "otp_store.invalidate",
          "delivery.send",
          "mfa_store.confirm",
          "mfa_store.rotate_recovery",
          "mfa_store.advance",
          "mfa_store.spend_recovery",
          "mfa_store.disable",
          "mfa_store.get",
          "passkey_store.list",
          "passkey_store.find",
          "passkey_store.add",
          "passkey_store.record_use",
          "passkey_store.rename",
          "passkey_store.remove",
          "challenge_store.put",
          "challenge_store.take");

  /** The identity error codes an error fault may name ({@code identity-ops.yaml}). */
  static final List<String> ERROR_CODES =
      List.of(
          "invalid_credentials",
          "invalid_token",
          "rate_limited",
          "weak_password",
          "identifier_taken",
          "email_not_verified",
          "mfa_not_enrolled",
          "mfa_already_enrolled",
          "passkey_limit_reached",
          "passkey_not_registered",
          "captcha_failed",
          "forbidden_origin");

  private static final Set<String> FAULT_KEYS =
      Set.of("optional", "plain", "error", "refuse", "after", "times", "before");

  private static final Map<String, Set<String>> CONFIG_KEYS =
      Map.ofEntries(
          Map.entry(
              "",
              Set.of(
                  "password",
                  "lockout",
                  "rate_limit",
                  "rate_limits",
                  "log_only",
                  "failed_sign_in_floor_ms",
                  "resolver",
                  "legacy",
                  "mfa",
                  "mail",
                  "external",
                  "passkeys",
                  "faults")),
          Map.entry("external", IdentityHarnessExternal.CONFIG_KEYS),
          Map.entry("passkeys", IdentityHarnessPasskeys.CONFIG_KEYS),
          Map.entry("passkeys.rate_limit", Set.of("limit", "window_ms")),
          Map.entry("mail", Set.of("codes")),
          Map.entry("mail.codes", Set.of("digits", "ttl_ms", "max_attempts")),
          Map.entry("resolver", Set.of("returns", "password", "login")),
          Map.entry("legacy", Set.of("id")),
          Map.entry("password", Set.of("iterations")),
          Map.entry("lockout", Set.of("max_attempts", "lock_duration_ms", "store")),
          Map.entry("lockout.store", Set.of("ttl_ms", "max_entries")),
          Map.entry("rate_limit", Set.of("limit", "window_ms")),
          Map.entry("rate_limits", Set.of("default", "sign_in")),
          Map.entry("rate_limits.default", Set.of("limit", "window_ms")),
          Map.entry("rate_limits.sign_in", Set.of("limit", "window_ms")),
          Map.entry("mfa", Set.of("recovery_code_count", "totp", "rate_limit", "log_only")),
          Map.entry("mfa.totp", Set.of("algorithm", "digits", "period_ms")),
          Map.entry("mfa.rate_limit", Set.of("limit", "window_ms")));

  /** A clock the control API sets and advances, in milliseconds. */
  static final class HarnessClock extends Clock {
    private final AtomicLong millis = new AtomicLong(START_MS);

    @Override
    public long millis() {
      return millis.get();
    }

    void set(long value) {
      millis.set(value);
    }

    void advance(long value) {
      millis.addAndGet(value);
    }

    @Override
    public Instant instant() {
      return Instant.ofEpochMilli(millis.get());
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }
  }

  /** A scenario sent arguments an op does not take: the harness answers 400. */
  static final class BadArgs extends RuntimeException {
    private static final long serialVersionUID = 1L;

    BadArgs(String message) {
      super(message);
    }
  }

  /** A configuration the harness refuses: the harness answers 400. */
  static final class BadConfig extends RuntimeException {
    private static final long serialVersionUID = 1L;

    BadConfig(String message) {
      super(message);
    }
  }

  /** One op: renames the arguments, calls the export and serialises its result. */
  @FunctionalInterface
  interface Op {
    @Nullable Object run(State state, Map<String, @Nullable Object> args) throws Exception;
  }

  final HarnessClock clock = new HarnessClock();
  private final ReentrantLock stateLock = new ReentrantLock();
  private @Nullable State state;

  private final ReentrantLock faultLock = new ReentrantLock();
  private Map<String, Map<String, @Nullable Object>> faults = Map.of();
  private final Map<String, Integer> hits = new HashMap<>();
  private final Map<String, Integer> fired = new LinkedHashMap<>();
  private final Set<String> running = new HashSet<>();

  private final ReentrantLock sinkLock = new ReentrantLock();
  private @Nullable List<Object> sink;
  private @Nullable List<Object> outbox;
  private @Nullable List<Object> befores;
  private long waitedNanos;

  private final ReentrantLock unmappedLock = new ReentrantLock();
  private final List<String> unmapped = new ArrayList<>();

  private final ReentrantLock brokenLock = new ReentrantLock();
  private int brokenStatus;
  private @Nullable String broken;

  IdentityHarness() {}

  // ---- process -----------------------------------------------------------------------------

  /**
   * Starts the harness.
   *
   * @param args {@code --port <n>} and {@code --exit-with-stdin}
   * @throws IOException when the server cannot start
   */
  public static void main(String[] args) throws IOException {
    int port = 0;
    boolean exitWithStdin = false;
    for (int i = 0; i < args.length; i++) {
      if (args[i].equals("--port") && i + 1 < args.length) {
        port = Integer.parseInt(args[++i]);
      } else if (args[i].equals("--exit-with-stdin")) {
        exitWithStdin = true;
      }
    }
    IdentityHarness harness = new IdentityHarness();
    HttpServer server =
        HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 0);
    server.createContext("/", harness::handle);
    server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
    server.start();
    System.out.println("Listening on http://127.0.0.1:" + server.getAddress().getPort());
    System.out.flush();
    if (exitWithStdin) {
      Thread.ofVirtual()
          .start(() -> {
            try {
              while (System.in.read() >= 0) {
                // keep reading until the runner closes standard input
              }
            } catch (IOException e) {
              // fall through to exit
            }
            System.exit(0);
          });
    }
  }

  private void handle(HttpExchange exchange) throws IOException {
    try (exchange) {
      byte[] body;
      try (InputStream in = exchange.getRequestBody()) {
        body = in.readAllBytes();
      }
      Response response;
      try {
        @Nullable Object parsed = body.length == 0 ? null : Json.parse(body);
        response = handle(exchange.getRequestMethod(), exchange.getRequestURI().getPath(), parsed);
      } catch (RuntimeException e) {
        response = invalid(String.valueOf(e.getMessage()));
      }
      if (response.body() == null) {
        exchange.sendResponseHeaders(response.status(), -1);
        return;
      }
      byte[] out = Json.write(response.body()).getBytes(StandardCharsets.UTF_8);
      exchange.getResponseHeaders().set("Content-Type", "application/json");
      exchange.sendResponseHeaders(response.status(), out.length);
      try (OutputStream os = exchange.getResponseBody()) {
        os.write(out);
      }
    }
  }

  /**
   * A control answer.
   *
   * @param status the HTTP status
   * @param body the JSON body, or {@code null} for none
   */
  record Response(int status, @Nullable Object body) {}

  private static Response invalid(String description) {
    return new Response(400, Map.of("error", "invalid_request", "error_description", description));
  }

  /**
   * Answers one control request.
   *
   * @param method the HTTP method
   * @param path the request path
   * @param body the parsed JSON body, or {@code null}
   * @return the answer
   */
  Response handle(String method, String path, @Nullable Object body) {
    if (method.equals("GET") && path.equals("/__conformance/info")) {
      Map<String, @Nullable Object> info = new LinkedHashMap<>();
      info.put("language", "java");
      info.put("role", "identity");
      info.put("ops", List.copyOf(IdentityHarnessOps.OP_ARGS.keySet()));
      info.put("op_args", IdentityHarnessOps.OP_ARGS);
      info.put("fault_points", FAULT_POINTS);
      info.put("error_codes", ERROR_CODES);
      return new Response(200, info);
    }
    if (method.equals("GET") && path.equals("/__conformance/identity/faults")) {
      faultLock.lock();
      try {
        return new Response(200, Map.of("fired", new LinkedHashMap<>(fired)));
      } finally {
        faultLock.unlock();
      }
    }
    if (!method.equals("POST")) {
      return new Response(404, Map.of("error", "not_found"));
    }
    return switch (path) {
      case "/__conformance/identity/reset" -> {
        stateLock.lock();
        try {
          state = null;
          clock.set(START_MS);
        } finally {
          stateLock.unlock();
        }
        setFaults(Map.of());
        yield new Response(204, null);
      }
      case "/__conformance/clock" -> {
        String refused = moveClock(body);
        yield refused != null
            ? invalid(refused)
            : new Response(200, Map.of("now_ms", clock.millis()));
      }
      case "/__conformance/identity/configure" -> {
        Map<String, @Nullable Object> config = body == null ? Map.of() : object(body, "config");
        String unknown = unknownKey(config, "");
        if (unknown != null) {
          yield invalid("unknown field " + unknown);
        }
        @Nullable Object rawFaults = config.get("faults");
        Map<String, @Nullable Object> armed =
            rawFaults == null ? Map.of() : object(rawFaults, "faults");
        String badFault = faultProblem(armed);
        if (badFault != null) {
          yield invalid(badFault);
        }
        State built;
        try {
          built = new State(this, config);
        } catch (RuntimeException e) {
          yield invalid(String.valueOf(e.getMessage()));
        }
        stateLock.lock();
        try {
          state = built;
        } finally {
          stateLock.unlock();
        }
        setFaults(armed);
        yield new Response(204, null);
      }
      case "/__conformance/identity/faults" -> {
        Map<String, @Nullable Object> armed = body == null ? Map.of() : object(body, "faults");
        String badFault = faultProblem(armed);
        if (badFault != null) {
          yield invalid(badFault);
        }
        setFaults(armed);
        yield new Response(204, null);
      }
      case "/__conformance/identity/call",
          "/__conformance/identity/batch",
          "/__conformance/identity/parallel" ->
          serveCalls(path, body);
      default -> new Response(404, Map.of("error", "not_found"));
    };
  }

  @SuppressWarnings("unchecked")
  static Map<String, @Nullable Object> object(@Nullable Object value, String what) {
    if (value instanceof Map<?, ?> map) {
      return (Map<String, @Nullable Object>) map;
    }
    throw new BadConfig(what + " must be an object");
  }

  private static @Nullable String unknownKey(Map<String, @Nullable Object> value, String path) {
    Set<String> allowed = CONFIG_KEYS.get(path);
    if (allowed == null) {
      return null;
    }
    for (Map.Entry<String, @Nullable Object> entry : value.entrySet()) {
      String key = entry.getKey();
      String full = path.isEmpty() ? key : path + "." + key;
      if (!allowed.contains(key)) {
        return full;
      }
      if (entry.getValue() instanceof Map<?, ?> inner) {
        @SuppressWarnings("unchecked")
        String deeper = unknownKey((Map<String, @Nullable Object>) inner, full);
        if (deeper != null) {
          return deeper;
        }
      }
    }
    return null;
  }

  // ---- clock and faults --------------------------------------------------------------------

  private @Nullable String moveClock(@Nullable Object body) {
    String refusal = "the body is { set_ms } or { advance_ms } in epoch milliseconds";
    if (!(body instanceof Map<?, ?> map) || map.size() != 1) {
      return refusal;
    }
    if (map.get("set_ms") instanceof Long set) {
      clock.set(set);
      return null;
    }
    if (map.get("advance_ms") instanceof Long advance && advance > 0) {
      clock.advance(advance);
      return null;
    }
    return refusal;
  }

  private static @Nullable String faultProblem(Map<String, @Nullable Object> armed) {
    for (Map.Entry<String, @Nullable Object> entry : armed.entrySet()) {
      String point = entry.getKey();
      if (!FAULT_POINTS.contains(point)) {
        return "the harness does not wrap fault point " + point;
      }
      if (!(entry.getValue() instanceof Map<?, ?> fault)) {
        return "fault " + point + " must be an object";
      }
      for (Object key : fault.keySet()) {
        if (!FAULT_KEYS.contains(key)) {
          return "fault " + point + " has unknown field " + key;
        }
      }
      @Nullable Object code = fault.get("error");
      if (code != null && !ERROR_CODES.contains(code)) {
        return "fault " + point + ": " + code + " is not an identity error code";
      }
      for (String key : List.of("after", "times")) {
        @Nullable Object n = fault.get(key);
        if (n != null && !(n instanceof Long count && count >= 0)) {
          return "fault " + point + ": " + key + " must be a non-negative integer";
        }
      }
      for (String key : List.of("plain", "refuse", "optional")) {
        @Nullable Object flag = fault.get(key);
        if (flag != null && !(flag instanceof Boolean)) {
          return "fault " + point + ": " + key + " must be a boolean";
        }
      }
      @Nullable Object before = fault.get("before");
      if (before == null) {
        continue;
      }
      if (!(before instanceof List<?> steps)) {
        return "fault " + point + ": before must be a list";
      }
      for (Object step : steps) {
        if (!(step instanceof Map<?, ?> s)) {
          return "fault " + point + ": a before step is exactly one of call or clock";
        }
        long kinds = s.keySet().stream().filter(k -> !"args".equals(k)).count();
        boolean isCall = s.containsKey("call");
        boolean isClock = s.containsKey("clock");
        if (kinds != 1 || isCall == isClock) {
          return "fault " + point + ": a before step is exactly one of call or clock";
        }
        if (isCall) {
          if (!(s.get("call") instanceof String op)
              || !IdentityHarnessOps.OP_ARGS.containsKey(op)) {
            return "fault " + point + ": the harness does not serve before op " + s.get("call");
          }
          String bad = IdentityHarnessOps.argProblem(op, s.get("args"));
          if (bad != null) {
            return "fault " + point + ": " + bad;
          }
        } else {
          boolean ok =
              s.get("clock") instanceof Map<?, ?> c
                  && c.size() == 1
                  && (c.get("set_ms") instanceof Long
                      || (c.get("advance_ms") instanceof Long advance && advance > 0));
          if (!ok) {
            return "fault "
                + point
                + ": a before clock step needs exactly one of set_ms or a positive advance_ms";
          }
        }
      }
    }
    return null;
  }

  @SuppressWarnings("unchecked")
  private void setFaults(Map<String, @Nullable Object> armed) {
    Map<String, Map<String, @Nullable Object>> copy = new HashMap<>();
    armed.forEach((point, fault) -> copy.put(point, (Map<String, @Nullable Object>) fault));
    faultLock.lock();
    try {
      faults = copy;
      hits.clear();
      fired.clear();
      running.clear();
    } finally {
      faultLock.unlock();
    }
  }

  /**
   * Applies the fault armed at {@code point}, if any. A fault is disarmed while its own {@code
   * before} steps run, and {@code after} and {@code times} count only outer hits.
   *
   * @param point the fault point
   * @return whether a lock write must be refused
   * @throws Exception the fault's failure
   */
  boolean hit(String point) throws Exception {
    Map<String, @Nullable Object> fault;
    List<?> before;
    faultLock.lock();
    try {
      fault = faults.get(point);
      if (fault == null || running.contains(point)) {
        return false;
      }
      int n = hits.merge(point, 1, Integer::sum) - 1;
      long after = fault.get("after") instanceof Long a ? a : 0;
      @Nullable Object times = fault.get("times");
      if (n < after || (times instanceof Long t && n >= after + t)) {
        return false;
      }
      fired.merge(point, 1, Integer::sum);
      before = fault.get("before") instanceof List<?> list ? list : List.of();
      if (!before.isEmpty()) {
        running.add(point);
      }
    } finally {
      faultLock.unlock();
    }
    if (!before.isEmpty()) {
      List<Object> outer;
      sinkLock.lock();
      try {
        outer = befores;
      } finally {
        sinkLock.unlock();
      }
      try {
        for (Object step : before) {
          Map<String, @Nullable Object> s = object(step, "before step");
          if (s.containsKey("clock")) {
            String refused = moveClock(s.get("clock"));
            if (refused != null) {
              fail(500, "before clock step at " + point + ": " + refused);
            }
            continue;
          }
          String op = String.valueOf(s.get("call"));
          Map<String, @Nullable Object> answer = new LinkedHashMap<>();
          answer.put("op", op);
          answer.putAll(invoke(op, s.get("args"), true));
          if (outer != null) {
            outer.add(answer);
          }
        }
      } finally {
        faultLock.lock();
        try {
          running.remove(point);
        } finally {
          faultLock.unlock();
        }
      }
    }
    if (Boolean.TRUE.equals(fault.get("plain"))) {
      throw new IllegalStateException("harness fault at " + point);
    }
    if (fault.get("error") instanceof String code) {
      throw new IdentityException(
          IdentityErrorCode.fromValue(code)
              .orElseThrow(() -> new IllegalStateException("unknown code " + code)));
    }
    return Boolean.TRUE.equals(fault.get("refuse"));
  }

  void fail(int status, String message) {
    brokenLock.lock();
    try {
      if (broken == null) {
        brokenStatus = status;
        broken = message;
      }
    } finally {
      brokenLock.unlock();
    }
  }

  // ---- sinks -------------------------------------------------------------------------------

  void emit(IdentityEvent event) {
    Map<String, @Nullable Object> json;
    try {
      json = eventJson(event);
    } catch (RuntimeException e) {
      fail(500, "the event " + event.type() + " does not serialise: " + e);
      return;
    }
    sinkLock.lock();
    try {
      if (sink != null) {
        sink.add(json);
      }
    } finally {
      sinkLock.unlock();
    }
  }

  /** Records a request the external transport refused because no fake upstream stands in. */
  void unmapped(String url) {
    unmappedLock.lock();
    try {
      unmapped.add(url);
    } finally {
      unmappedLock.unlock();
    }
  }

  private List<String> takeUnmapped() {
    unmappedLock.lock();
    try {
      List<String> out = List.copyOf(unmapped);
      unmapped.clear();
      return out;
    } finally {
      unmappedLock.unlock();
    }
  }

  void deliver(Map<String, @Nullable Object> entry) {
    sinkLock.lock();
    try {
      if (outbox != null) {
        outbox.add(entry);
      }
    } finally {
      sinkLock.unlock();
    }
  }

  void waited(Duration duration) {
    sinkLock.lock();
    try {
      waitedNanos += duration.toNanos();
    } finally {
      sinkLock.unlock();
    }
  }

  // ---- calls -------------------------------------------------------------------------------

  private Response serveCalls(String path, @Nullable Object body) {
    State current;
    stateLock.lock();
    try {
      current = state;
    } finally {
      stateLock.unlock();
    }
    if (current == null) {
      return new Response(503, Map.of("error", "not_seeded"));
    }
    boolean single = path.endsWith("/call");
    List<Map<String, @Nullable Object>> calls = new ArrayList<>();
    if (single) {
      calls.add(object(body, "the call"));
    } else {
      if (!(object(body, "the body").get("calls") instanceof List<?> list)) {
        return invalid("calls must be a list");
      }
      for (Object call : list) {
        calls.add(object(call, "a call"));
      }
    }
    for (Map<String, @Nullable Object> call : calls) {
      if (!(call.get("op") instanceof String op) || !IdentityHarnessOps.OP_ARGS.containsKey(op)) {
        return new Response(
            404, Map.of("error", "unknown_op", "op", String.valueOf(call.get("op"))));
      }
    }
    for (Map<String, @Nullable Object> call : calls) {
      String bad = IdentityHarnessOps.argProblem((String) call.get("op"), call.get("args"));
      if (bad != null) {
        return invalid(bad);
      }
    }
    brokenLock.lock();
    try {
      broken = null;
    } finally {
      brokenLock.unlock();
    }
    List<Map<String, @Nullable Object>> answers = new ArrayList<>();
    if (path.endsWith("/parallel")) {
      CountDownLatch start = new CountDownLatch(1);
      try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
        List<Future<Map<String, @Nullable Object>>> futures = new ArrayList<>();
        for (Map<String, @Nullable Object> call : calls) {
          futures.add(
              pool.submit(() -> {
                start.await();
                return invoke((String) call.get("op"), call.get("args"), false);
              }));
        }
        start.countDown();
        for (Future<Map<String, @Nullable Object>> future : futures) {
          answers.add(future.get());
        }
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        return new Response(
            500, Map.of("error", "harness_failure", "error_description", "interrupted"));
      } catch (java.util.concurrent.ExecutionException e) {
        return new Response(
            500,
            Map.of("error", "harness_failure", "error_description", String.valueOf(e.getCause())));
      }
    } else {
      for (Map<String, @Nullable Object> call : calls) {
        answers.add(invoke((String) call.get("op"), call.get("args"), true));
      }
    }
    brokenLock.lock();
    try {
      if (broken != null) {
        String code = brokenStatus == 400 ? "invalid_request" : "harness_failure";
        return new Response(brokenStatus, Map.of("error", code, "error_description", broken));
      }
    } finally {
      brokenLock.unlock();
    }
    return new Response(200, single ? answers.get(0) : Map.of("answers", answers));
  }

  /**
   * Runs one op and answers it with the events, outbox and floor wait it caused.
   *
   * @param op the op
   * @param rawArgs its arguments
   * @param record whether to record events, the outbox and waits
   * @return the answer
   */
  Map<String, @Nullable Object> invoke(String op, @Nullable Object rawArgs, boolean record) {
    State current;
    stateLock.lock();
    try {
      current = state;
    } finally {
      stateLock.unlock();
    }
    Map<String, @Nullable Object> answer = new LinkedHashMap<>();
    List<Object> events = new ArrayList<>();
    List<Object> delivered = new ArrayList<>();
    List<Object> before = new ArrayList<>();
    List<Object> prevSink = null;
    List<Object> prevOutbox = null;
    List<Object> prevBefores = null;
    long prevWaited = 0;
    if (record) {
      sinkLock.lock();
      try {
        prevSink = sink;
        prevOutbox = outbox;
        prevBefores = befores;
        prevWaited = waitedNanos;
        sink = events;
        outbox = delivered;
        befores = before;
        waitedNanos = 0;
      } finally {
        sinkLock.unlock();
      }
    }
    long waited = 0;
    try {
      Map<String, @Nullable Object> args = rawArgs == null ? Map.of() : object(rawArgs, "args");
      Op run = IdentityHarnessOps.OPS.get(op);
      if (current == null || run == null) {
        throw new IllegalStateException("no state or op for " + op);
      }
      answer.put("ok", run.run(current, args));
    } catch (BadArgs e) {
      fail(400, op + ": " + e.getMessage());
      answer.put("error", Map.of("code", "unexpected"));
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      answer.put("error", Map.of("code", "unexpected"));
    } catch (Exception e) {
      answer.put("error", errorJson(e));
    } finally {
      if (record) {
        sinkLock.lock();
        try {
          waited = waitedNanos;
          sink = prevSink;
          outbox = prevOutbox;
          befores = prevBefores;
          waitedNanos = prevWaited;
        } finally {
          sinkLock.unlock();
        }
      }
    }
    if (record) {
      answer.put("events", events);
      answer.put("outbox", delivered);
      answer.put("waited_ms", Math.round(waited / 1_000_000.0));
      if (!before.isEmpty()) {
        answer.put("before_answers", before);
      }
    }
    List<String> refused = takeUnmapped();
    if (!refused.isEmpty()) {
      answer.put("unmapped", refused);
    }
    answer.put("now_ms", clock.millis());
    return answer;
  }

  /** An outermost identity error with the library's own status; anything else is unexpected. */
  static Map<String, @Nullable Object> errorJson(Exception error) {
    if (error instanceof IdentityHarnessExternal.Refused refused) {
      return IdentityHarnessExternal.errorJson(refused);
    }
    if (!(error instanceof IdentityException e)) {
      return Map.of("code", "unexpected");
    }
    Map<String, @Nullable Object> out = new LinkedHashMap<>();
    out.put("code", e.code().value());
    out.put("status", e.status());
    e.retryAfter().ifPresent(d -> out.put("retry_after_ms", ms(d)));
    return out;
  }

  // ---- serialisation -----------------------------------------------------------------------

  /** Epoch milliseconds, saturated at the {@code long} range. */
  static long ms(Instant instant) {
    try {
      return instant.toEpochMilli();
    } catch (ArithmeticException e) {
      return instant.isBefore(Instant.EPOCH) ? Long.MIN_VALUE : Long.MAX_VALUE;
    }
  }

  /** Milliseconds, saturated at the {@code long} range. */
  static long ms(Duration duration) {
    try {
      return duration.toMillis();
    } catch (ArithmeticException e) {
      return duration.isNegative() ? Long.MIN_VALUE : Long.MAX_VALUE;
    }
  }

  private static String snake(String name) {
    StringBuilder out = new StringBuilder();
    for (int i = 0; i < name.length(); i++) {
      char c = name.charAt(i);
      if (Character.isUpperCase(c)) {
        out.append('_').append(Character.toLowerCase(c));
      } else {
        out.append(c);
      }
    }
    return out.toString();
  }

  /**
   * Serialises an event with canonical field names: record components in snake_case, times and
   * durations as {@code *_ms}, enums by their wire value, and absent values left out.
   *
   * @param event the event
   * @return its JSON object
   */
  static Map<String, @Nullable Object> eventJson(IdentityEvent event) {
    Map<String, @Nullable Object> out = new LinkedHashMap<>();
    out.put("type", event.type());
    RecordComponent[] components = event.getClass().getRecordComponents();
    if (components == null) {
      throw new IllegalStateException(event.getClass() + " is not a record");
    }
    for (RecordComponent component : components) {
      Object value;
      try {
        value = component.getAccessor().invoke(event);
      } catch (ReflectiveOperationException e) {
        throw new LinkageError("cannot read " + component, e);
      }
      if (value == null) {
        continue;
      }
      String name = snake(component.getName());
      switch (value) {
        case Instant instant -> out.put(name + "_ms", ms(instant));
        case Duration duration -> out.put(name + "_ms", ms(duration));
        case Enum<?> constant -> out.put(name, wireValue(constant));
        case String s -> out.put(name, s);
        case Boolean b -> out.put(name, b);
        case Integer n -> out.put(name, n);
        case Long n -> out.put(name, n);
        default ->
            throw new IllegalStateException(
                "cannot serialise " + value.getClass().getSimpleName() + " in " + event.type());
      }
    }
    return out;
  }

  private static String wireValue(Enum<?> constant) {
    try {
      Method value = constant.getDeclaringClass().getMethod("value");
      return String.valueOf(value.invoke(constant));
    } catch (ReflectiveOperationException e) {
      throw new LinkageError("no value() on " + constant.getDeclaringClass(), e);
    }
  }

  // ---- configuration -----------------------------------------------------------------------

  private static @Nullable Map<String, @Nullable Object> section(
      Map<String, @Nullable Object> config, String key) {
    @Nullable Object value = config.get(key);
    return value == null ? null : object(value, key);
  }

  private static @Nullable Long integer(Map<String, @Nullable Object> config, String key) {
    @Nullable Object value = config.get(key);
    if (value == null) {
      return null;
    }
    if (value instanceof Long n) {
      return n;
    }
    throw new BadConfig(key + " must be an integer");
  }

  private static int intValue(long value, String key) {
    if (value < Integer.MIN_VALUE || value > Integer.MAX_VALUE) {
      throw new BadConfig(key + " is out of range");
    }
    return (int) value;
  }

  private static @Nullable Duration millis(Map<String, @Nullable Object> config, String key) {
    @Nullable Object value = config.get(key);
    if (value == null) {
      return null;
    }
    if (UNBOUNDED.equals(value)) {
      return LARGEST;
    }
    if (value instanceof Long n) {
      return Duration.ofMillis(n);
    }
    throw new BadConfig(key + " must be an integer or \"unbounded\"");
  }

  private static @Nullable Integer count(Map<String, @Nullable Object> config, String key) {
    @Nullable Object value = config.get(key);
    if (value == null) {
      return null;
    }
    if (UNBOUNDED.equals(value)) {
      return Integer.MAX_VALUE;
    }
    if (value instanceof Long n) {
      return intValue(n, key);
    }
    throw new BadConfig(key + " must be an integer or \"unbounded\"");
  }

  private static boolean flag(Map<String, @Nullable Object> config, String key) {
    @Nullable Object value = config.get(key);
    if (value == null) {
      return false;
    }
    if (value instanceof Boolean b) {
      return b;
    }
    throw new BadConfig(key + " must be a boolean");
  }

  private static @Nullable String text(Map<String, @Nullable Object> config, String key) {
    @Nullable Object value = config.get(key);
    if (value == null) {
      return null;
    }
    if (value instanceof String s) {
      return s;
    }
    throw new BadConfig(key + " must be a string");
  }

  /** One configured harness: services over fault-injecting stores. */
  static final class State {
    final IdentityHarness harness;
    final IdentityHarnessUsers users;
    final MemoryLockoutStore locks;
    final DefaultAccountLockout lockout;
    final MemoryRateLimitStore rates = new MemoryRateLimitStore();
    final DefaultRateLimiter limiter;
    final MemoryMfaStore mfaStore = new MemoryMfaStore();
    final IdentityService<IdentityHarnessUsers.User> service;
    final MfaService mfa;
    final IdentityHarnessExternal.@Nullable ExternalState external;
    final IdentityHarnessPasskeys.@Nullable PasskeysState passkeys;

    State(IdentityHarness harness, Map<String, @Nullable Object> config) {
      this.harness = harness;
      Clock clock = harness.clock;
      IdentityHarnessUsers.Hit hit = harness::hit;
      users = new IdentityHarnessUsers(hit);

      Map<String, @Nullable Object> lockConfig = section(config, "lockout");
      Map<String, @Nullable Object> lockStore =
          lockConfig == null ? null : section(lockConfig, "store");
      Duration ttl = lockStore == null ? null : millis(lockStore, "ttl_ms");
      Integer maxEntries = lockStore == null ? null : count(lockStore, "max_entries");
      locks =
          new MemoryLockoutStore(
              ttl == null ? MemoryLockoutStore.DEFAULT_TTL : ttl,
              maxEntries == null ? MemoryLockoutStore.DEFAULT_MAX_ENTRIES : maxEntries,
              clock);
      DefaultAccountLockout.Builder lockBuilder =
          DefaultAccountLockout.builder(IdentityHarnessStores.lockout(locks, hit)).clock(clock);
      if (lockConfig != null) {
        Long maxAttempts = integer(lockConfig, "max_attempts");
        if (maxAttempts != null) {
          lockBuilder.maxAttempts(intValue(maxAttempts, "max_attempts"));
        }
        Duration lockDuration = millis(lockConfig, "lock_duration_ms");
        if (lockDuration != null) {
          lockBuilder.lockDuration(lockDuration);
        }
      }
      lockout = lockBuilder.build();

      RateLimitStore rateStore = IdentityHarnessStores.rate(rates, hit);
      Map<String, @Nullable Object> rateLimit = section(config, "rate_limit");
      limiter = limiter(rateStore, rateLimit == null ? Map.of() : rateLimit, clock);

      Map<String, @Nullable Object> password = section(config, "password");
      Long iterations = password == null ? null : integer(password, "iterations");
      PasswordIdentityService passwords =
          iterations == null
              ? new PasswordIdentityService()
              : new PasswordIdentityService(intValue(iterations, "iterations"));

      IdentityService.Builder<IdentityHarnessUsers.User> builder =
          IdentityService.builder(users)
              .clock(clock)
              .onEvent(harness::emit)
              .sleeper(harness::waited);
      if (password != null) {
        builder.passwords(passwords);
      }
      Map<String, @Nullable Object> legacy = section(config, "legacy");
      if (legacy != null) {
        String id = text(legacy, "id");
        builder.legacyVerifiers(
            List.of(id == null ? new Pbkdf2Verifier() : new Pbkdf2Verifier(id)));
      }
      Map<String, @Nullable Object> resolver = section(config, "resolver");
      if (resolver != null) {
        builder.resolveUnknownIdentifier(resolver(resolver, passwords));
      }
      if (lockConfig != null) {
        builder.lockout(lockout);
      }
      if (flag(config, "log_only")) {
        builder.protectionMode(ProtectionMode.LOG_ONLY);
      }
      Long floor = integer(config, "failed_sign_in_floor_ms");
      if (floor != null) {
        builder.failedSignInFloor(Duration.ofMillis(floor));
      }
      Map<String, @Nullable Object> limits = section(config, "rate_limits");
      if (limits != null) {
        Map<String, @Nullable Object> fallback = section(limits, "default");
        if (fallback != null) {
          builder.rateLimiter(limiter(rateStore, fallback, clock));
        }
        Map<String, @Nullable Object> signIn = section(limits, "sign_in");
        if (signIn != null) {
          builder.rateLimiters(
              IdentityRateLimiters.builder().signIn(limiter(rateStore, signIn, clock)).build());
        }
      }
      Map<String, @Nullable Object> mail = section(config, "mail");
      if (mail != null) {
        builder.tokens(
            new TokenFlowService(
                IdentityHarnessStores.tokens(new MemoryTokenFlowStore(), hit), clock));
        builder.delivery(delivery());
        Map<String, @Nullable Object> codes = section(mail, "codes");
        if (codes != null) {
          EmailOtpService.Builder otp =
              EmailOtpService.builder(IdentityHarnessStores.otp(new MemoryOtpStore(), hit))
                  .clock(clock);
          Long digits = integer(codes, "digits");
          if (digits != null) {
            otp.digits(intValue(digits, "digits"));
          }
          Long codeTtl = integer(codes, "ttl_ms");
          if (codeTtl != null) {
            otp.ttl(Duration.ofMillis(codeTtl));
          }
          Long maxAttempts = integer(codes, "max_attempts");
          if (maxAttempts != null) {
            otp.maxAttempts(intValue(maxAttempts, "max_attempts"));
          }
          builder.otp(otp.build());
        }
      }
      service = builder.build();

      MfaService.Builder mfaBuilder =
          MfaService.builder(IdentityHarnessStores.mfa(mfaStore, hit))
              .clock(clock)
              .onEvent(harness::emit);
      Map<String, @Nullable Object> mfaConfig = section(config, "mfa");
      if (mfaConfig != null) {
        Long recovery = integer(mfaConfig, "recovery_code_count");
        if (recovery != null) {
          mfaBuilder.recoveryCodeCount(intValue(recovery, "recovery_code_count"));
        }
        if (flag(mfaConfig, "log_only")) {
          mfaBuilder.protectionMode(ProtectionMode.LOG_ONLY);
        }
        Map<String, @Nullable Object> mfaLimit = section(mfaConfig, "rate_limit");
        if (mfaLimit != null) {
          mfaBuilder.rateLimiter(limiter(rateStore, mfaLimit, clock));
        }
        Map<String, @Nullable Object> totp = section(mfaConfig, "totp");
        if (totp != null) {
          TotpParams defaults = TotpParams.DEFAULTS;
          String algorithm = text(totp, "algorithm");
          Long digits = integer(totp, "digits");
          Long period = integer(totp, "period_ms");
          if (period != null && period % 1000 != 0) {
            throw new BadConfig("mfa.totp.period_ms must be whole seconds");
          }
          mfaBuilder.totp(
              new TotpParams(
                  digits == null ? defaults.digits() : intValue(digits, "digits"),
                  period == null ? defaults.periodSeconds() : intValue(period / 1000, "period_ms"),
                  algorithm == null ? defaults.algorithm() : TotpAlgorithm.fromValue(algorithm)));
        }
      }
      mfa = mfaBuilder.build();

      Map<String, @Nullable Object> externalConfig = section(config, "external");
      external =
          externalConfig == null
              ? null
              : IdentityHarnessExternal.build(externalConfig, clock, harness::unmapped);

      Map<String, @Nullable Object> passkeyConfig = section(config, "passkeys");
      if (passkeyConfig == null) {
        passkeys = null;
      } else {
        Map<String, @Nullable Object> passkeyLimit = section(passkeyConfig, "rate_limit");
        passkeys =
            IdentityHarnessPasskeys.build(
                passkeyConfig,
                clock,
                hit,
                harness::emit,
                passkeyLimit == null ? null : limiter(rateStore, passkeyLimit, clock));
      }
    }

    private static DefaultRateLimiter limiter(
        RateLimitStore store, Map<String, @Nullable Object> limit, Clock clock) {
      DefaultRateLimiter.Builder builder = DefaultRateLimiter.builder(store).clock(clock);
      Long max = integer(limit, "limit");
      if (max != null) {
        builder.limit(max);
      }
      Duration window = millis(limit, "window_ms");
      if (window != null) {
        builder.window(window);
      }
      return builder.build();
    }

    /** The {@code resolver} setting: a resolver whose answer the scenario picks. */
    private IdentityService.UnknownIdentifierResolver<IdentityHarnessUsers.User> resolver(
        Map<String, @Nullable Object> config, PasswordIdentityService passwords) {
      String returns = text(config, "returns");
      String password = text(config, "password");
      String login = text(config, "login");
      if (returns == null
          || !List.of("create", "none", "fail", "not_checked", "existing").contains(returns)) {
        throw new BadConfig(
            "resolver.returns must be one of create, none, fail, not_checked, existing");
      }
      if (returns.equals("create") != (password != null)) {
        throw new BadConfig("resolver.password goes with returns: create, and only with it");
      }
      if (returns.equals("existing") != (login != null)) {
        throw new BadConfig("resolver.login goes with returns: existing, and only with it");
      }
      return (identifier, submitted) ->
          switch (returns) {
            case "create" ->
                submitted.expose().equals(password)
                    ? users.create(
                        Map.of(
                            "login",
                            identifier,
                            "email",
                            identifier.contains("@") ? identifier : ""),
                        passwords.hash(submitted))
                    : null;
            case "fail" -> throw new IllegalStateException("the resolver failed");
            case "not_checked" -> throw new com.udibo.oauth2.identity.PasswordNotCheckedException();
            case "existing" -> users.byLogin(String.valueOf(login)).orElse(null);
            default -> null;
          };
    }

    /** Delivery hooks that write what they receive to the outbox, after {@code delivery.send}. */
    private DeliveryHooks delivery() {
      return DeliveryHooks.builder()
          .sendPasswordReset(message -> link("password_reset", message))
          .sendEmailVerification(message -> link("email_verification", message))
          .sendAccountUnlock(message -> link("account_unlock", message))
          .sendSignInLink(message -> link("sign_in_link", message))
          .sendSignInCode(this::code)
          .build();
    }

    private void link(String kind, DeliveryMessage message) throws Exception {
      harness.hit("delivery.send");
      Map<String, @Nullable Object> entry = new LinkedHashMap<>();
      entry.put("kind", kind);
      entry.put("to", message.to());
      entry.put("user_id", message.subject());
      entry.put("token", message.token().expose());
      entry.put("expires_at_ms", ms(message.expiresAt()));
      if (kind.equals("sign_in_link")) {
        entry.put("binding", message.binding());
      }
      harness.deliver(entry);
    }

    private void code(CodeDeliveryMessage message) throws Exception {
      harness.hit("delivery.send");
      Map<String, @Nullable Object> entry = new LinkedHashMap<>();
      entry.put("kind", "sign_in_code");
      entry.put("to", message.to());
      entry.put("user_id", message.subject());
      entry.put("code", message.code().expose());
      entry.put("expires_at_ms", ms(message.expiresAt()));
      harness.deliver(entry);
    }
  }
}
