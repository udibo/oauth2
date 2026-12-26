# frozen_string_literal: true

require_relative "test_helper"

class BrowserTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Browser = OAuth.const_get(:Browser)
  def test_browser_path_stack
    assert_equal "/a/b", Browser.normalized_path("/a/./c/%2E./b?q=/%2e#fragment")
    assert_equal "//b", Browser.normalized_path("/a/..//b")
    assert_equal "/a/", Browser.normalized_path("/a/b/..")
    assert_equal "/a/", Browser.normalized_path("/a/.")
  end

  def test_ruby_encoding_and_configuration
    assert_equal "/", OAuth.safe_return_to("/\xff".b)
    assert_equal "/", OAuth.safe_return_to("/\u{1f310}", max_length: 2)
    assert_equal "/\u{1f310}", OAuth.safe_return_to("/\u{1f310}".b, max_length: 3)
    assert_raises(ArgumentError) { OAuth.safe_return_to("/", max_length: -1) }
    assert_raises(ArgumentError) { OAuth.login_continuation("/", authorize_endpoint: "a b") }
    assert_equal "/auth/login?return_to=%2F%C3%A9%20a", OAuth.login_continuation("/é a".b)
    assert_equal "/start?state=x", OAuth.login_continuation("/start?state=x", authorize_endpoint: "/start")
  end

  def test_sessionless_cross_site_post_stays_local
    metadata = { issuer: "https://issuer.example", end_session_endpoint: "https://issuer.example/end" }
    transport = ->(_request, **) { OAuth::Response.new(status: 200, body: JSON.generate(metadata)) }
    app = OAuth::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web",
                         rp_initiated_logout: true, transport: transport)
    request = OAuth::Request.new(method: "POST", url: "https://app.example/auth/logout",
                                 headers: [%w[Origin https://other.example]])
    response = app.call(request)

    assert_equal 303, response.status
    assert_equal "https://app.example/", response.header("location")
    same = OAuth::Request.new(method: "POST", url: request.url, headers: [%w[Origin https://app.example]])

    assert app.call(same).header("location").start_with?("https://issuer.example/end?")
  end

  def test_routing_configuration
    options = { origin: "https://app.example", issuer: "https://issuer.example", client_id: "web" }

    [{ callback: "//other" }, { login: "/auth/session" }, { session: "/a/%252e%252e/b" },
     { session: "/a?query" }, { session: "/a b" }, { "login" => "/start" }].each do |paths|
      assert_raises(ArgumentError) { OAuth::Bff.new(**options, paths: paths) }
    end
    [{ csrf_header: "Content-Type" }, { csrf_header: "x-forwarded-for" }, { csrf_value: OAuth::Secret.new("") },
     { csrf_value: false }, { backchannel_logout: { "replay" => false } }].each do |invalid|
      assert_raises(ArgumentError) { OAuth::Bff.new(**options, **invalid) }
    end

    route = +"/account"
    app = OAuth::Bff.new(**options, paths: { session: route }, csrf_header: "X-Check", csrf_value: OAuth::Secret.new("ok"),
                                    forward_headers: ["x-check"])
    route.clear
    request = OAuth::Request.new(method: "GET", url: "https://app.example/account", headers: [%w[x-check ok]])

    assert_equal "/account", app.paths.fetch(:session)
    assert_empty app.send(:filtered, request)
    assert app.send(:valid_csrf?, request)
    refute app.send(:valid_csrf?, OAuth::Request.new(method: "GET", url: request.url, headers: [%w[x-check wrong]]))
  end

  def test_proxy_configuration_is_snapshotted_and_cannot_override_forbidden_fields
    settings = { origin: "https://app.example", issuer: "https://issuer.example", client_id: "web" }

    [nil, "x-trace", [:trace], ["x-header\n"]].each do |names|
      assert_raises(ArgumentError) { OAuth::Bff.new(**settings, forward_headers: names) }
    end
    names = %w[X-Test cookie cookie2 x-csrf dpop authorization accept-encoding host forwarded x-forwarded-for x-trace]
    bff = OAuth::Bff.new(**settings, forward_headers: names)
    names << "later"
    request = OAuth::Request.new(method: "GET", url: "https://app.example/api",
                                 headers: names.map { |name| [name, "value"] } + [%w[connection x-trace]])

    assert_equal [%w[x-test value]], bff.send(:filtered, request)
  end

  def test_upstream_cors_headers_are_dropped
    bff = OAuth::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web")
    reply = OAuth::Response.new(status: 200, headers: [%w[Access-Control-Allow-Origin https://other.example],
                                                       %w[access-control-allow-credentials true], %w[x-up 1]])

    assert_equal [%w[x-up 1]], bff.send(:filtered, reply)
  end

  def test_an_upstream_url_is_mapped_only_under_the_mount
    bff = OAuth::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web",
                         api_upstream: "https://api.example/v1")

    { "https://api.example/v1/next?a=1" => "/api/next?a=1", "?page=2" => "/api/items?page=2",
      "https://api.example/v1/../auth/logout" => nil, "https://api.example/v1/%2e%2e/auth" => nil,
      "https://internal.example/v1/x" => nil, "https://user@api.example/v1/x" => nil,
      "http://[" => nil }.each do |value, expected|
      mapped = bff.send(:mounted_url, "https://api.example/v1/items", value)
      expected.nil? ? assert_nil(mapped, value) : assert_equal(expected, mapped, value)
    end
  end

  def test_an_invalid_token_challenge_is_read_by_scheme_and_quoting
    client = OAuth::DirectClient.allocate

    { 'Bearer error="invalid_token"' => true, 'Basic realm="x", bearer error=invalid_token' => true,
      'Bearer realm="api", DPoP error="invalid_token"' => false,
      'Bearer error="insufficient_scope", error_description="error=invalid_token"' => false,
      'Bearer realm="x, error=invalid_token' => false }.each do |field, expected|
      assert_equal expected, client.send(:challenge?, field, "Bearer", "invalid_token"), field
    end
  end

  def test_login_state_carries_a_recorded_session
    bff = OAuth::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web",
                         same_site: "Strict")
    session = OAuth::Secret.new("a.s~b/é")
    key, recorded = bff.send(:login_state, bff.send(:with_recorded, "browser.s~key", session))

    assert_equal "browser.s~key", key
    assert_equal session.expose, recorded.expose
    assert_equal ["browser", nil], bff.send(:login_state, "browser")
    assert_equal ["browser.s~!", nil], bff.send(:login_state, "browser.s~!")
    [OAuth::Crypto.base64url("x" * 513), OAuth::Crypto.base64url("\xff".b), ""].each do |ignored|
      assert_equal ["browser", nil], bff.send(:login_state, "browser.s~#{ignored}")
    end
  end

  def test_cookie_header
    SharedInputs.vector("bff-cookie-header").fetch("cases").each do |row|
      value = Browser.cookie(row["cookie"], row["cookie_name"])
      row["value"] ? assert_equal(row["value"], value, row["name"]) : assert_nil(value, row["name"])
    end
  end

  def test_proxy_paths
    SharedInputs.vector("bff-proxy-url").fetch("cases").each do |row|
      resolve = lambda {
        Browser.proxy_url(row.fetch("base"), row.fetch("request_url"), strip_prefix: row.fetch("strip_prefix", ""))
      }
      if row["error"]
        error = assert_raises(ArgumentError, row["name"], &resolve)
        assert_equal row["error"], error.message
      else
        assert_equal row.fetch("url"), resolve.call, row["name"]
      end
    end
  end

  def test_pending_cookies
    data = SharedInputs.vector("bff-auth-request-cookie")
    store = cookies(data)

    data.fetch("sealed").each_value do |value|
      assert_equal data.fetch("pending"), store.pending(OAuth::Secret.new(value))
    end
  end

  def test_session_cookies
    data = SharedInputs.vector("bff-session-cookie")
    store = cookies(data)
    { "sealed" => "session", "sealed_minimal" => "minimal" }.each do |key, expected|
      data.fetch(key).each_value do |value|
        row = store.read(OAuth::Secret.new(value))

        assert_equal data.fetch(expected), OAuth::SessionRecord.stored(row)
      end
    end
  end

  def test_renews_a_released_session
    data = SharedInputs.vector("bff-session-cookie")
    store = cookies(data)
    data.fetch("sealed_upgrade").each_value do |value|
      cookie = OAuth::Secret.new(value)
      renewed = store.update(cookie, store.read(cookie))

      assert_equal data.fetch("upgrade"), OAuth::SessionRecord.stored(store.read(renewed))
    end
  end

  def test_cookie_key_configuration_and_snapshot
    current = OAuth::Crypto.random_token

    [[], [current, OAuth::Secret.new("short")]].each do |keys|
      assert_raises(ArgumentError) { OAuth::BrowserCookies.new(secret: keys) }
    end
    [{ context: "" }, { context: "\xff".b }, { context: "x" * 1024 }, { max_pending: 0 }, { max_age: 0 }].each do |invalid|
      assert_raises(ArgumentError) { OAuth::BrowserCookies.new(secret: current, **invalid) }
    end
    data = SharedInputs.vector("bff-session-cookie")
    keys = [current, OAuth::Secret.new(data.fetch("secret"))]
    clock = OAuth::Testing::ManualClock.new(now: Time.at(Rational(data.fetch("now_ms"), 1000)))
    options = { context: data.fetch("key_context"), clock: clock }
    store = OAuth::BrowserCookies.new(secret: keys, **options)
    keys.clear
    row = store.read(OAuth::Secret.new(data.fetch("sealed").fetch("typescript")))
    single = OAuth::BrowserCookies.new(secret: current, **options)

    assert_equal data.fetch("session"), OAuth::SessionRecord.stored(single.read(store.create(row)))
    oversized = row.merge(tokens: row.fetch(:tokens).merge("id_token" => OAuth::Secret.new("a" * 4000))).freeze

    refute store.read(store.create(oversized)).fetch(:tokens).key?("id_token")
    assert oversized.fetch(:tokens).key?("id_token")
    assert_raises(OAuth::SessionCookieTooLargeError) { store.create(row.merge(user: { "name" => "x" * 4000 })) }
  end

  def test_pending_cookie_does_not_mutate_caller_records
    store = OAuth::BrowserCookies.new(secret: OAuth::Crypto.random_token)
    record = { "createdAt" => (OAuth::Clock.new.now.to_r * 1000).floor, "codeVerifier" => "x" * 1500 }
    input = { "a" => record, "b" => record }.freeze

    assert_equal ["b"], store.pending(store.seal_pending(input, keep: "b")).keys
    assert_raises(OAuth::SessionCookieTooLargeError) do
      store.seal_pending({ "a" => record.merge("codeVerifier" => "x" * 4000) })
    end
  end

  private

  def cookies(data)
    clock = OAuth::Testing::ManualClock.new(now: Time.at(Rational(data.fetch("now_ms"), 1000)))
    OAuth::BrowserCookies.new(secret: OAuth::Secret.new(data.fetch("secret")), context: data.fetch("key_context"),
                              clock: clock)
  end
end

class BrowserRequestsTest < Minitest::Test
  OAuth = Udibo::OAuth2

  def test_expired_input_cannot_displace_a_live_record
    clock = OAuth::Testing::ManualClock.new(now: Time.at(600))
    store = OAuth::MemoryBrowserRequests.new(browsers: 1, limit: 1, clock: clock)
    state = OAuth::Secret.new("state")
    row = { created_at: clock.now, code_verifier: OAuth::Secret.new("verifier") }
    first = store.save(nil, state, row)
    store.save(first, OAuth::Secret.new("expired"), row.merge(created_at: Time.at(0)))
    store.save(nil, state, row.merge(created_at: Time.at(0)))

    assert store.take(first, state)
  end

  def test_expired_entries_go_before_older_writes
    clock = OAuth::Testing::ManualClock.new(now: Time.at(600))
    store = OAuth::MemoryBrowserRequests.new(browsers: 2, limit: 2, clock: clock)
    state = OAuth::Secret.new("state")
    row = { created_at: clock.now, code_verifier: OAuth::Secret.new("verifier") }
    expired = row.merge(created_at: Time.at(0))
    first = store.save(nil, state, row)
    store.save(nil, state, expired)
    store.save(nil, state, row)
    store.save(first, OAuth::Secret.new("old"), expired)
    store.save(first, OAuth::Secret.new("new"), row)

    assert store.take(first, state)
    assert_nil store.take(first, OAuth::Secret.new("old"))
  end

  def test_concurrent_callbacks
    store = OAuth::MemoryBrowserRequests.new(limit: 2, browsers: 2)
    state = OAuth::Secret.new("state")
    record = { created_at: Time.at(0), code_verifier: OAuth::Secret.new("verifier") }
    key = store.save(nil, state, record)
    other = store.save(nil, OAuth::Secret.new("other"), record)

    assert_nil store.take(other, state)
    threads = Array.new(16) { Thread.new { store.take(key, state) } }

    assert_equal 1, threads.filter_map(&:value).length
    assert_nil store.take(key, state)
  end

  def test_storage_configuration
    options = { origin: "https://app.example", issuer: "https://issuer.example", client_id: "web" }
    assert_raises(ArgumentError) { OAuth::MemoryBrowserRequests.new(limit: 0) }
    assert_raises(ArgumentError) { OAuth::Bff.new(**options, auth_request_storage: Object.new) }
    assert_raises(ArgumentError) { OAuth::Bff.new(**options, session_store: Object.new, backchannel_logout: {}) }
  end
end

class LocalProtectionTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Kit = OAuth::Testing

  def test_local_resource_block
    client = Data.define(:id).new("web")
    fixture = Kit::MemoryAuthorizationServer.new(clients: [{ client: client }])
    store = fixture.services.fetch(:tokens)
    [nil, OAuth::Secret.new(SecureRandom.hex(32))].each do |secret|
      app = OAuth::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web",
                           csrf_header: "X-Check", cookie_secret: secret)
      browser = Kit::BrowserSession.new(app)
      cookie = browser.authenticate(token_store: store, client: client, scope: OAuth::Scope.parse("read"))
      headers = [["cookie", cookie.expose], %w[x-check yes]]
      request = OAuth::Request.new(method: "GET", url: "https://app.example/data", headers: headers)
      reply = app.protect(request, resource_server: fixture.server, required_scope: OAuth::Scope.parse("read")) do |token|
        OAuth::Response.new(status: 200, body: token.client.id, headers: [["set-cookie", "app=1"]])
      end

      assert_equal "web", reply.body
      assert_equal(secret ? 2 : 1, reply.values("set-cookie").length)
      assert_nil request.header("authorization")
      unsafe = OAuth::Request.new(method: "GET", url: request.url, headers: headers.take(1))

      refused = app.protect(unsafe, resource_server: fixture.server) { flunk }

      assert_equal 403, refused.status
      assert_equal "Send the x-check header. See https://www.udibo.com/docs/oauth2/ruby/guides/add-sign-in",
                   JSON.parse(refused.body).fetch("error_description")
      explicit = OAuth::Request.new(method: "GET", url: request.url,
                                    headers: headers + [["authorization", "Bearer unknown"]])

      assert_equal 401, app.protect(explicit, resource_server: fixture.server) { flunk }.status
    end
  end
end

class BrowserClientSecurityTest < Minitest::Test
  OAuth = Udibo::OAuth2
  BrowserClient = OAuth.const_get(:BrowserClient)
  TARGET = "https://app.example/"

  def client(transport, clock: OAuth::Clock.new, endpoints: nil)
    BrowserClient.new(issuer: "https://issuer.example", client_id: "web", transport: transport, clock: clock,
                      endpoints: endpoints)
  end

  def signed_in(client)
    tokens = { "access_token" => OAuth::Secret.new("access"), "refresh_token" => OAuth::Secret.new("refresh"),
               "token_type" => "Bearer" }
    client.resume({ tokens: tokens, expires_at: nil, sub: "user" })
  end

  def test_sign_out_returns_the_local_target_when_the_provider_cannot_be_reached
    down = ->(*, **) { raise OAuth::TransportError, "unreachable" }

    assert_equal TARGET, signed_in(client(down)).sign_out(TARGET, true)
  end

  def test_sign_out_returns_the_local_target_when_revocation_fails
    refused = ->(*, **) { OAuth::Response.new(status: 503, body: "{}") }
    endpoints = { "revocation" => "https://issuer.example/revoke", "jwks" => "https://issuer.example/jwks" }

    assert_equal TARGET, signed_in(client(refused, endpoints: endpoints)).sign_out(TARGET, true)
  end

  def test_logout_tokens_fetch_the_key_set_at_most_once_per_interval
    fetches = 0
    transport = lambda do |*, **|
      fetches += 1
      OAuth::Response.new(status: 200, body: '{"keys":[]}')
    end
    clock = OAuth::Testing::ManualClock.new(now: Time.at(1_800_000_000))
    verifier = client(transport, clock: clock, endpoints: { "jwks" => "https://issuer.example/jwks" })
    header = OAuth::Crypto.base64url('{"alg":"ES256","kid":"unknown"}')
    junk = "#{header}.e30.c2ln"

    5.times { assert_nil verifier.logout_claims(junk) }
    assert_nil verifier.logout_claims("not-a-token")
    assert_equal 1, fetches

    clock.advance(milliseconds: 31_000)

    assert_nil verifier.logout_claims(junk)
    assert_nil verifier.logout_claims(junk)
    assert_equal 2, fetches

    clock.advance(milliseconds: 3_600_000)

    assert_nil verifier.logout_claims("not-a-token")
    assert_equal 3, fetches
  end
end

class IdTokenKeysTest < Minitest::Test
  OAuth = Udibo::OAuth2
  IdTokenKeys = OAuth.const_get(:IdTokenKeys)

  def test_an_expired_key_set_is_not_used_while_the_issuer_is_unreachable
    clock = OAuth::Testing::ManualClock.new(now: Time.at(1_800_000_000))
    cache = IdTokenKeys.new(clock)
    keys = [{ "kid" => "old" }]

    assert_equal keys, cache.fetch("https://issuer.example/jwks") { keys }
    clock.advance(milliseconds: 3_601_000)
    assert_raises(OAuth::TransportError) do
      cache.fetch("https://issuer.example/jwks") { raise OAuth::TransportError, "unreachable" }
    end
    assert_raises(OAuth::TransportError) { cache.fetch("https://issuer.example/jwks") { flunk "fetched again" } }
    clock.advance(milliseconds: 31_000)

    assert_equal [], cache.fetch("https://issuer.example/jwks") { [] }
  end
end

class BrowserCookiesLifetimeTest < Minitest::Test
  OAuth = Udibo::OAuth2

  def test_resealing_does_not_extend_a_session_past_its_max_age
    clock = OAuth::Testing::ManualClock.new(now: Time.at(1_800_000_000))
    store = OAuth::BrowserCookies.new(secret: OAuth::Crypto.random_token, clock: clock, max_age: 60)
    tokens = { "access_token" => OAuth::Secret.new("access"), "token_type" => "Bearer" }
    cookie = store.create({ tokens: tokens, created_at: clock.now })
    clock.advance(milliseconds: 50_000)
    cookie = store.update(cookie, store.read(cookie))

    refute_nil store.read(cookie)
    clock.advance(milliseconds: 10_000)

    assert_nil store.read(cookie)
  end
end
