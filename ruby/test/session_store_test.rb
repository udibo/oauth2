# frozen_string_literal: true

require_relative "test_helper"

class SessionStoreTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Kit = OAuth::Testing::Contracts
  # The contract builds its rows at registration, even if other suites run first.
  clock = OAuth::Testing::ManualClock.new(now: Time.at(0))
  cases = Kit.session_store(clock: clock) { |age| OAuth::MemorySessionStore.new(max_age: age, clock: clock) }
  Kit.minitest(self, cases)

  def test_update_does_not_extend_the_session
    start = Time.at(0)
    clock = OAuth::Testing::ManualClock.new(now: start)
    store = OAuth::MemorySessionStore.new(clock: clock, max_age: 60)
    id = store.create({ created_at: start, tokens: {} })

    clock.advance(milliseconds: 59_999)
    updated = store.update(id, { created_at: clock.now, tokens: {} })

    assert_equal start, store.read(updated).fetch(:created_at)

    clock.advance(milliseconds: 1)

    assert_nil store.read(updated)
  end

  def test_provider_id_is_wrapped_until_an_explicit_storage_or_response_boundary
    wire = { "tokens" => { "accessToken" => "example", "tokenType" => "Bearer" },
             "createdAt" => 0, "updatedAt" => 0, "sub" => "user",
             "user" => { "sub" => "user", "sid" => "provider-id" }, "sid" => "provider-id" }
    row = OAuth::SessionRecord.restore(wire)

    assert_instance_of OAuth::Secret, row.fetch(:sid)
    refute_includes row.inspect, "provider-id"
    refute_includes JSON.generate(row), "provider-id"
    assert_equal wire, OAuth::SessionRecord.stored(row)
    session = Data.define(:user, :sid, :client).new(row[:user], row[:sid], Data.define(:remaining).new(nil))
    app = OAuth::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web")

    assert_equal wire["user"], JSON.parse(app.send(:session_info, session).body)["user"]
    assert OAuth::SessionRecord.matches_logout?(row, sid: "provider-id")
    refute OAuth::SessionRecord.matches_logout?(row, sid: "other", sub: "user")
    assert_raises(ArgumentError) { OAuth::SessionRecord.snapshot(row.merge(sid: "raw")) }
  end

  def test_invalid_logout_session_ids_cannot_fall_back_to_the_subject
    app = OAuth::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web",
                         backchannel_logout: {}, clock: OAuth::Testing::ManualClock.new(now: Time.at(100)))
    request = OAuth::Request.new(method: "POST", url: "https://app.example/auth/backchannel",
                                 headers: [%w[Content-Type application/x-www-form-urlencoded]],
                                 body: "logout_token=example")
    verifier = app.instance_variable_get(:@verifier)
    ["", "[REDACTED]"].each do |sid|
      refute OAuth::SessionRecord.matches_logout?({ sub: "user" }, sub: "user", sid: sid)
      verifier.define_singleton_method(:logout_claims) do |_token|
        { "sub" => "user", "sid" => sid, "jti" => "logout", "exp" => 160 }
      end

      assert_equal 400, app.call(request).status
    end
  end

  def test_session_options
    assert_raises(ArgumentError) { OAuth::MemorySessionStore.new(limit: 0) }
    assert_raises(ArgumentError) do
      OAuth::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web",
                     cookie_secret: OAuth::Secret.new("x" * 32), session_store: OAuth::MemorySessionStore.new)
    end
  end

  def test_browser_session_fixture_adapts_to_both_storage_modes
    clock = OAuth::Testing::ManualClock.new(now: Time.at(100))
    client = Data.define(:id).new("web")
    fixture = OAuth::Testing::MemoryAuthorizationServer.new(clock: clock, clients: [{ client: client }])
    tokens = fixture.services.fetch(:tokens)
    [nil, OAuth::Crypto.random_token].each do |key|
      app = OAuth::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: client.id,
                           clock: clock, cookie_secret: key)
      browser = OAuth::Testing::BrowserSession.new(app)
      cookie = browser.authenticate(client: client, token_store: tokens, claims: { "sub" => "person" })
      row = browser.read(cookie)
      value = OAuth::Secret.new(cookie.expose.split("=", 2).last)

      assert_instance_of OAuth::Secret, cookie
      assert_equal client.id, tokens.get_token(row.dig(:tokens, "access_token").expose).client.id
      assert_equal "person", browser.read(value).dig(:user, "sub")
      assert_operator browser.read(browser.expire(cookie)).fetch(:expires_at), :<, clock.now
      assert_raises(ArgumentError) { browser.read(OAuth::Secret.new("missing=value")) }
      assert_raises(ArgumentError) { browser.expire(OAuth::Secret.new("absent")) }
    end
  end

  def test_expired_input_cannot_displace_a_live_record
    clock = OAuth::Testing::ManualClock.new(now: Time.at(600))
    store = OAuth::MemorySessionStore.new(limit: 1, max_age: 600, clock: clock)
    key = store.create({ created_at: clock.now, tokens: {} })
    store.create({ created_at: Time.at(0), tokens: {} })

    assert store.read(key)
  end

  def test_expired_entries_go_before_older_writes
    clock = OAuth::Testing::ManualClock.new(now: Time.at(600))
    store = OAuth::MemorySessionStore.new(limit: 2, max_age: 600, clock: clock)
    keys = [600, 0, 600].map { |at| store.create({ created_at: Time.at(at), tokens: {} }) }

    assert store.read(keys.first)
    assert_nil store.read(keys[1])
  end

  def test_snapshots_and_fiber_ownership
    store = OAuth::MemorySessionStore.new(limit: 1)
    names = [+"original"]
    row = { created_at: OAuth::Clock.new.now, user: { "names" => names }, tokens: {} }
    old = store.create(row)
    key = store.create(row)
    names.first.clear

    assert_nil store.read(old)
    assert_equal ["original"], store.read(key).dig(:user, "names")
    store.with_refresh_lock(key) do |lease|
      assert_raises(OAuth::Error) { Fiber.new { lease.update(row) }.resume }
    end
  end
end
