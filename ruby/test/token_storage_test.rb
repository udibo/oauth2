# frozen_string_literal: true

require_relative "test_helper"

class TokenStorageTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Secret = OAuth::Secret
  Bundle = OAuth::TokenBundle

  def setup
    @access = OAuth::MemoryTokenStorage.new
    @refresh = OAuth::MemoryRefreshTokenStorage.new
    @options = { issuer: "https://issuer.example", client_id: "app",
                 endpoints: { "token" => "https://issuer.example/token" },
                 token_storage: @access, refresh_token_storage: @refresh }
  end

  def test_caller_managed_exchange_does_not_write_the_live_session
    @access.set(Bundle.new(access_token: Secret.new("active")))
    @refresh.set(Secret.new("current"))
    pending = OAuth::MemoryAuthRequestStorage.new
    clock = OAuth::Testing::ManualClock.new(now: Time.at(100))
    state = Secret.new("state")
    pending.set(state, { code_verifier: OAuth::Crypto.generate_code_verifier, created_at: clock.now, max_age: nil,
                         scope_forwarded: false, return_to: "/account" })
    transport = lambda do |*, **|
      OAuth::Response.new(status: 200, body: '{"access_token":"different","token_type":"Bearer","refresh_token":"rotated"}')
    end
    client = OAuth::DirectClient.new(**@options, transport: transport, clock: clock, redirect_uri: "https://app.example/cb")
    exchange = client.exchange_authorization_code(code: Secret.new("code"), state: state, auth_request_storage: pending)

    assert_nil pending.get(state)
    assert_nil exchange.fetch(:max_age)
    refute exchange.fetch(:scope_forwarded)
    assert_equal "/account", exchange.fetch(:return_to)
    assert_predicate exchange, :frozen?
    assert_predicate exchange.fetch(:raw), :frozen?
    assert exchange.fetch(:tokens).access_token.matches?("different")
    rotated = client.exchange_refresh_token(exchange.fetch(:refresh_token), previous: exchange.fetch(:tokens))

    assert rotated.fetch(:refresh_token).matches?("rotated")
    assert @access.get.access_token.matches?("active")
    assert @refresh.get.matches?("current")
  end

  def test_exchange_argument_types
    client = OAuth::DirectClient.new(**@options)
    assert_raises(ArgumentError) { client.exchange_refresh_token("unwrapped") }
    assert_raises(ArgumentError) { client.exchange_refresh_token(Secret.new("")) }
    assert_raises(ArgumentError) { client.exchange_refresh_token(Secret.new("token"), previous: {}) }
    pending = OAuth::MemoryAuthRequestStorage.new
    assert_raises(ArgumentError) do
      client.exchange_authorization_code(code: Secret.new("code"), state: Secret.new("state"), auth_request_storage: pending)
    end
  end

  def test_storage_round_trip
    time = Time.at(1, 123_456_789, :nanosecond).getlocal("+05:30")
    bundle = Bundle.new(access_token: Secret.new("example"), id_token: Secret.new("id"),
                        subject: "user", scope: "openid", expires_at: time)
    loaded = Bundle.restore(JSON.parse(JSON.generate(bundle.stored)))

    assert_predicate loaded, :frozen?
    assert_equal time, loaded.expires_at
    assert_equal "openid", loaded.scope
    assert_equal "user", loaded.subject
    assert loaded.id_token.matches?("id")
    assert loaded.access_token.matches?("example")
    refute_includes loaded.inspect, "example"
    refute_includes JSON.generate(loaded), "example"
    assert_raises(ArgumentError) { Bundle.restore(bundle.stored.merge("access_token_expires_at" => "2026-12-12T12:00:00")) }
    assert_raises(ArgumentError) { Bundle.restore(bundle.stored.merge("access_token" => "[REDACTED]")) }
    assert_raises(ArgumentError) { Bundle.restore({ access_token: "value" }) }
    assert_raises(ArgumentError) { Bundle.restore({}) }
  end

  def test_storage_type_checks
    assert_raises(ArgumentError) { @access.set("raw") }
    assert_raises(ArgumentError) { @refresh.set("raw") }
    assert_raises(ArgumentError) { @refresh.set(Secret.new("")) }
    assert_raises(ArgumentError) { Bundle.new(access_token: "raw") }
    assert_raises(ArgumentError) { Bundle.new(access_token: Secret.new("access"), token_type: "other") }
    @access.set(Bundle.new(access_token: Secret.new("example"), token_type: "DPoP"))
    assert_raises(ArgumentError) { OAuth::DirectClient.new(**@options) }
    client = OAuth::DirectClient.new(**@options, token_storage: OAuth::MemoryTokenStorage.new, refresh_token_storage: nil)
    assert_raises(ArgumentError) { client.device_authorize }
  end

  def test_resume_storage_in_another_client
    @access.set(Bundle.new(access_token: Secret.new("example"), expires_at: Time.at(0)))
    @refresh.set(Secret.new("refresh"))
    transport = lambda do |request, **|
      if request.method == "POST"
        OAuth::Response.new(status: 200, body: '{"access_token":"replacement","token_type":"Bearer"}')
      else
        OAuth::Response.new(status: 204)
      end
    end
    client = OAuth::DirectClient.new(**@options, transport: transport)
    client.request(method: "GET", url: "https://api.example")

    assert @access.get.access_token.matches?("replacement")
    assert @refresh.get.matches?("refresh")
  end

  def test_writer_failure_clears_both_slots
    def @access.set(_bundle)
      raise IOError
    end
    transport = lambda do |*, **|
      OAuth::Response.new(status: 200, body: '{"access_token":"example","token_type":"Bearer","refresh_token":"refresh"}')
    end
    client = OAuth::DirectClient.new(**@options, transport: transport)

    assert_raises(IOError) { client.device_poll(device_code: Secret.new("test")) }
    assert_nil @access.get
    assert_nil @refresh.get
    assert_raises(ArgumentError) { client.request(method: "GET", url: "https://api.example") }
  end
end
