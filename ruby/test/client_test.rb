# frozen_string_literal: true

require_relative "test_helper"

class ClientTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Client = OAuth::DirectClient
  OPTIONS = { issuer: "https://issuer.example", client_id: "app", redirect_uri: "https://app.example/cb?version=1",
              endpoints: { "authorization" => "https://issuer.example/authorize",
                           "token" => "https://issuer.example/token" } }.freeze

  def test_invalid_options
    assert_raises(ArgumentError) { Client.new(**OPTIONS, issuer: "") }
    assert_raises(ArgumentError) { Client.new(**OPTIONS, issuer: "http://issuer.example") }
    assert_raises(ArgumentError) { Client.new(**OPTIONS, issuer: "bad url") }
    assert_raises(ArgumentError) { Client.new(**OPTIONS, timeout_seconds: 0) }
    assert_raises(ArgumentError) { Client.new(**OPTIONS, timeout_seconds: Float::INFINITY) }
    assert_raises(ArgumentError) { Client.new(**OPTIONS, client_secret: "plaintext") }
    assert_raises(ArgumentError) { Client.new(**OPTIONS, client_secret: OAuth::Secret.new("")) }
    assert_raises(ArgumentError) { Client.new(**OPTIONS, token_endpoint_auth_method: "client_secret_post") }
    assert_raises(ArgumentError) { Client.new(**OPTIONS, allow_insecure_endpoints: "true") }
    assert_raises(ArgumentError) { Client.new(**OPTIONS).authorize }
    client = Client.new(**OPTIONS, auth_request_storage: OAuth::MemoryAuthRequestStorage.new,
                                   refresh_token_storage: OAuth::MemoryRefreshTokenStorage.new)
    assert_raises(ArgumentError) { client.authorize(extra: { state: "value" }) }
    assert_raises(ArgumentError) { client.authorize(extra: { "client_secret" => "value" }) }
    assert_raises(ArgumentError) { client.callback("https://app.example/cb?version=2&state=missing") }
  end

  def test_origin_override_preserves_the_configured_path
    client = Client.new(**OPTIONS, issuer: "https://issuer.example/team",
                                   auth_request_storage: OAuth::MemoryAuthRequestStorage.new,
                                   refresh_token_storage: OAuth::MemoryRefreshTokenStorage.new)
    origin = "https://login.example"
    url = URI.parse(client.authorize(origin: origin))

    assert_equal "login.example", url.host
    assert_equal "/authorize", url.path
    assert_nil client.verify_authorization_response_issuer({ "iss" => ["#{origin}/team"] }, origin: origin)
    assert_raises(ArgumentError) { client.verify_authorization_response_issuer({ "iss" => origin }, origin: origin) }
    assert_raises(ArgumentError) { client.authorize(origin: "#{origin}/team") }
  end

  def test_callback_handler_gets_a_fixed_error
    codes = []
    app = OAuth::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web",
                         on_callback_error: lambda { |_, error|
                           codes << error.code
                           OAuth::Response.new(status: 400)
                         })
    app.call(OAuth::Request.new(method: "GET", url: "https://app.example/auth/callback?error=untrusted"))

    assert_equal ["invalid_request"], codes
  end

  def test_nonce_requires_an_id_token_before_committing_the_session
    transport = lambda do |_, **|
      OAuth::Response.new(status: 200, body: '{"access_token":"example","token_type":"Bearer"}')
    end
    client = Client.new(**OPTIONS, transport: transport, auth_request_storage: OAuth::MemoryAuthRequestStorage.new,
                                   refresh_token_storage: OAuth::MemoryRefreshTokenStorage.new)
    url = client.authorize(scope: "openid", extra: { "nonce" => "request" })
    state = URI.decode_www_form(URI.parse(url).query).to_h.fetch("state")

    assert_raises(OAuth::TransportError) do
      client.callback("#{OPTIONS.fetch(:redirect_uri)}&state=#{state}&code=example")
    end
    refute client.session.fetch(:authenticated)
  end

  def test_two_threads_claim_one_callback
    calls = Queue.new
    transport = lambda do |request, **|
      calls << request.method
      OAuth::Response.new(status: 200, body: '{"access_token":"example","token_type":"Bearer"}')
    end
    client = Client.new(**OPTIONS, transport: transport, auth_request_storage: OAuth::MemoryAuthRequestStorage.new,
                                   refresh_token_storage: OAuth::MemoryRefreshTokenStorage.new)
    url = client.authorize(extra: { "prompt" => "login" })
    state = URI.decode_www_form(URI.parse(url).query).to_h.fetch("state")
    callback = "#{OPTIONS.fetch(:redirect_uri)}&state=#{state}&code=example"
    workers = Array.new(2) do
      Thread.new do
        client.callback(callback)
        :issued
      rescue ArgumentError
        :refused
      end
    end

    assert_equal %i[issued refused], workers.map(&:value).sort
    assert_equal 1, calls.length
    refute_includes client.inspect, state
  end

  def test_poll_scheduler_and_session_lock
    clock = OAuth::Testing::ManualClock.new(now: Time.at(0))
    code = OAuth::Secret.new("device")
    replies = %w[slow_down authorization_pending]
    transport = lambda do |*, **|
      reason = replies.shift
      if reason
        OAuth::Response.new(status: 400, body: JSON.generate(error: reason))
      else
        OAuth::Response.new(status: 200, body: '{"access_token":"example","token_type":"Bearer"}')
      end
    end
    client = Client.new(**OPTIONS, clock: clock, transport: transport,
                                   refresh_token_storage: OAuth::MemoryRefreshTokenStorage.new)
    delays = []
    error = assert_raises(OAuth::Error) do
      client.poll_device_token(device_code: code, interval: 1) do |seconds|
        delays << seconds
        clock.advance(milliseconds: seconds * 1000)
        Thread.new { client.device_poll(device_code: code) }.value if replies.empty?
      end
    end

    assert_equal "invalid_grant", error.code
    assert_equal [6, 6], delays
  end

  def test_device_authorization_keeps_the_user_code_out_of_logs
    link = "https://issuer.example/verify?user_code=JHGF-PQRS"
    body = { device_code: "polling", user_code: "JHGF-PQRS", verification_uri: "https://issuer.example/verify",
             verification_uri_complete: link, expires_in: 600 }
    client = Client.new(**OPTIONS, transport: ->(*, **) { OAuth::Response.new(status: 200, body: JSON.generate(body)) },
                                   endpoints: OPTIONS.fetch(:endpoints).merge("device_authorization" => "https://issuer.example/device"),
                                   refresh_token_storage: OAuth::MemoryRefreshTokenStorage.new)

    grant = client.device_authorize

    refute_includes grant.inspect, "JHGF-PQRS"
    assert_equal link, grant.fetch("verification_uri_complete").expose
  end

  def test_scheduler_deadline_and_cancellation
    clock = OAuth::Testing::ManualClock.new(now: Time.at(0))
    code = OAuth::Secret.new("device")
    transport = ->(*, **) { OAuth::Response.new(status: 400, body: '{"error":"authorization_pending"}') }
    client = Client.new(**OPTIONS, clock: clock, transport: transport,
                                   refresh_token_storage: OAuth::MemoryRefreshTokenStorage.new)
    assert_raises(ArgumentError) { client.poll_device_token(device_code: code, interval: "1") }
    assert_raises(ArgumentError) { client.poll_device_token(device_code: code, expires_at: nil) }
    assert_raises(ArgumentError) { client.poll_device_token(device_code: "") }
    assert_raises(IOError) { client.poll_device_token(device_code: code) { raise IOError } }
    assert_raises(OAuth::Error) do
      client.poll_device_token(device_code: code, expires_at: Time.at(2)) do |seconds|
        clock.advance(milliseconds: (seconds * 1000).ceil)
      end
    end
    assert_equal Time.at(2), clock.now
  end

  def test_introspection_transport_contract
    transport = lambda do |request, **|
      assert_equal "https://issuer.example/inspect", request.url
      assert_equal "access_token", URI.decode_www_form(request.body).to_h.fetch("token_type_hint")
      OAuth::Response.new(status: 200, body: '{"active":false}')
    end
    token = OAuth::Secret.new("value")
    assert_raises(ArgumentError) { Client.new(**OPTIONS).introspect(token) }
    client = Client.new(**OPTIONS, client_secret: OAuth::Secret.new("example"), transport: transport,
                                   endpoints: { "introspection" => "https://issuer.example/inspect" })
    assert_raises(ArgumentError) { client.introspect(token, token_type_hint: "other") }
    assert_raises(ArgumentError) { client.introspect("") }
    refute client.introspect(token, token_type_hint: "access_token").fetch("active")
  end
end
