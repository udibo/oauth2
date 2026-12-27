# frozen_string_literal: true

require_relative "test_helper"

class ClientSessionTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Secret = OAuth::Secret

  def setup
    @clock = OAuth::Testing::ManualClock.new(now: Time.at(100))
    @access = OAuth::MemoryTokenStorage.new
    @refresh = OAuth::MemoryRefreshTokenStorage.new
    @pending = OAuth::MemoryAuthRequestStorage.new
    @state = Secret.new("pending")
    @pending.set(@state, { created_at: @clock.now })
    @refresh.set(Secret.new("current"))
    @access.set(OAuth::TokenBundle.new(access_token: Secret.new("fixture"), subject: "user", expires_at: Time.at(110)))
    @endpoints = %w[revocation token end_session jwks].to_h { |name| [name, "https://issuer.example/#{name}"] }
  end

  def client(&transport)
    OAuth::DirectClient.new(issuer: "https://issuer.example", client_id: "app", endpoints: @endpoints,
                            token_storage: @access, refresh_token_storage: @refresh, clock: @clock,
                            auth_request_storage: @pending, transport: transport)
  end

  def test_logout_storage_cleanup_on_driver_failure
    def @access.clear
      raise IOError
    end
    attempts = []
    application = client do |request, **|
      attempts << request.method
      raise OAuth::TransportError
    end
    assert_raises(IOError) { application.logout }
    assert_equal ["POST"], attempts
    assert_nil @refresh.get
    assert_nil @pending.get(@state)
    assert_same OAuth::DirectClient::SIGNED_OUT, application.session
  end

  def test_logout_wraps_redirect_and_clears_stores_before_transport
    @access.set(OAuth::TokenBundle.new(access_token: Secret.new("fixture"), id_token: Secret.new("hint")))
    cleared = false
    application = client do |*, **|
      cleared = !@access.get && !@refresh.get && !@pending.get(@state)
      OAuth::Response.new(status: 204)
    end
    redirect = application.logout(return_to: "https://app.example/done")

    assert cleared
    assert_equal Secret::REDACTED, redirect.inspect
    assert_includes URI.decode_www_form(URI.parse(redirect.expose).query).to_h.keys, "id_token_hint"
    assert_nil application.user
  end

  def test_scoped_listener_does_not_remove_a_previous_subscription
    application = client { |*, **| OAuth::Response.new(status: 204) }
    events = []
    listener = ->(event) { events << event.fetch(:type) }
    stop = application.subscribe(&listener)
    assert_raises(IOError) do
      application.with_subscription(listener) do
        application.logout
        raise IOError
      end
    end
    application.logout
    stop.call
    application.logout

    assert_equal %i[logged_out logged_out logged_out], events
  end

  def test_listeners_can_query_unsubscribe_and_raise_outside_the_session_lock
    application = client { |*, **| OAuth::Response.new(status: 204) }
    seen = []
    application.subscribe { raise IOError }
    callback = lambda do |event|
      seen << [event.fetch(:type), event.fetch(:reason), event.frozen?, application.session.fetch(:authenticated)]
    end
    remove = application.subscribe(&callback)
    application.subscribe(&callback)
    application.logout
    remove.call
    remove.call
    application.logout

    assert_equal [[:logged_out, :user, true, false]], seen
    assert_raises(ArgumentError) { application.subscribe }
  end

  def test_listener_does_not_reenter_itself_on_a_failed_session_read
    @endpoints["userinfo"] = "https://issuer.example/userinfo"
    application = client { |*, **| raise IOError }
    events = []
    application.subscribe do |event|
      events << event.fetch(:type)
      application.session
    end
    application.session

    assert_equal [:error], events
  end

  def test_refresh_listener_reads_the_committed_bundle
    @access.clear
    application = client do |*, **|
      OAuth::Response.new(status: 200, body: '{"access_token":"fixture","token_type":"Bearer"}')
    end
    events = []
    application.subscribe { |event| events << [event[:type], event[:tokens].equal?(@access.get)] }
    application.renew_session

    assert_equal [[:token_refreshed, true], [:authenticated, true]], events
  end

  def test_transient_driver_failure_and_dead_grant
    attempts = 0
    application = client do |*, **|
      attempts += 1
      raise IOError if attempts == 1

      OAuth::Response.new(status: 400, body: '{"error":"invalid_grant"}')
    end

    assert_equal 10, application.session[:session_expires_in]
    @clock.advance(milliseconds: 10_000)

    assert_equal 0, application.renew_session[:session_expires_in]
    assert @refresh.get
    assert_same OAuth::DirectClient::SIGNED_OUT, application.renew_session
    assert_nil @refresh.get
    assert_nil @access.get
    assert_nil @pending.get(@state)
    @endpoints.delete("end_session")

    assert_nil client.logout
  end

  def test_restored_id_claims_require_a_matching_verified_subject
    key = OAuth::SigningKey.generate
    claims = { "iss" => "https://issuer.example", "aud" => "app", "sub" => "user", "iat" => 100, "exp" => 200 }
    id = key.sign(claims)
    transport = ->(*, **) { OAuth::Response.new(status: 200, body: JSON.generate("keys" => [key.public_jwk])) }
    %w[user other].each do |subject|
      @access.set(OAuth::TokenBundle.new(access_token: Secret.new("fixture"), subject: subject, id_token: id))

      assert_equal subject == "user", client(&transport).session[:authenticated]
    end
  end

  def test_userinfo_adapter_preserves_exact_names_and_binds_subject
    @endpoints["userinfo"] = "https://issuer.example/userinfo"
    body = '{"sub":"user","display_name":"a","displayName":"b"}'
    application = client { |*, **| OAuth::Response.new(status: 200, body: body) }

    assert_equal %w[a b], application.user.values_at("display_name", "displayName")
    body = '{"sub":"other"}'

    assert_same OAuth::DirectClient::SIGNED_OUT, application.session
  end
end
