# frozen_string_literal: true

require_relative "test_helper"
require_relative "../conformance/server"

class ServerSpecTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Kit = OAuth::Testing
  DEVICE = "urn:ietf:params:oauth:grant-type:device_code"
  ISSUER = "https://as.example"

  def setup
    @clock = Kit::ManualClock.new(now: Time.at(1_767_225_600))
    @users = Kit::MemoryUserService.new
    @clients = Kit::MemoryClientService.new(users: @users)
    @user = ServerHarness::User.new("user", "alice", {})
    @users.add(@user)
    @client = ServerHarness::Client.new("app", ["authorization_code", DEVICE], "none", [], [], nil, "opaque",
                                        nil, false, nil)
    @clients.add(@client)
    @codes = Kit::MemoryAuthorizationCodeService.new(clients: @clients, users: @users, clock: @clock)
    @devices = Kit::MemoryDeviceAuthorizationService.new(clients: @clients, users: @users, clock: @clock)
    @tokens = Kit::MemoryTokenStore.new(users: @users, clients: @clients, codes: @codes, devices: @devices, clock: @clock)
    @base = { issuer: ISSUER, clients: @clients, tokens: @tokens, users: @users, clock: @clock }
    @server = OAuth::AuthorizationServer.new(**@base, codes: @codes, devices: @devices, login: ->(*) {},
                                                      authorization_code: true, device_code: true,
                                                      verification_uri: "#{ISSUER}/verify")
  end

  def test_refresh_preserves_original_permissions
    client = @client.with(id: "rotating", grant_types: %w[authorization_code refresh_token])
    @clients.add(client)
    server = OAuth::AuthorizationServer.new(**@base, refresh_token: true, authorization_code: true, codes: @codes,
                                                     login: ->(*) {})
    request = OAuth::Request.new(method: "POST", url: "#{ISSUER}/token")
    @tokens.save_refresh_token(OAuth::RefreshToken.new(
                                 access_token: OAuth::Secret.new("initial"), client: client, user: @user,
                                 refresh_token: OAuth::Secret.new("parent"),
                                 scope: OAuth::Scope.parse("read write")
                               ))
    rotate = lambda do |value, scope|
      params = { "grant_type" => "refresh_token", "refresh_token" => value, "scope" => scope }.compact
      JSON.parse(server.send(:issue, request, client, "none", params).body)
    end
    first = rotate.call("parent", "read")

    assert_equal "read", first.fetch("scope")
    successor = first.fetch("refresh_token")

    stored = @tokens.get_refresh_token(successor)

    assert_equal @clock.now, stored.family_created_at
    refute_nil stored.family_id
    assert_equal "read write", stored.refresh_scope.to_s
    assert_equal "invalid_scope", assert_raises(OAuth::Error) { rotate.call(successor, "admin") }.code
    assert_equal "read write", rotate.call(successor, nil).fetch("scope")
  end

  def test_oidc_configuration_and_logger
    [{ require_oidc: true }, { max_id_token_bytes: 0 }, { max_body_bytes: -1 },
     { max_token_body_bytes: 0 }].each do |options|
      assert_raises(ArgumentError) { OAuth::AuthorizationServer.new(**@base, **options) }
    end
    events = []
    logger = Object.new
    logger.define_singleton_method(:error) { |message| events << message }
    token = OAuth::Token.new(client: @client, user: @user, access_token: OAuth::Crypto.random_token,
                             scope: OAuth::Scope.parse("openid"), authentication_context: { "acr" => "single" })
    contexts = []
    claims = lambda do |_user, _scope, context|
      contexts << context
      { "name" => "person" }
    end
    server = OAuth::AuthorizationServer.new(**@base, signing_keys: [OAuth::SigningKey.generate], require_oidc: true,
                                                     claims: claims, max_id_token_bytes: 1, logger: logger,
                                                     max_body_bytes: 2)
    assert_raises(OAuth::Error) { server.send(:token_response, token, nil) }
    reply = server.send(:token_response, token, nil, refreshing: true)

    refute JSON.parse(reply.body).key?("id_token")
    assert_equal ["ID token omitted from refresh response because it exceeded max_id_token_bytes"], events
    assert_same token.authentication_context, contexts.first
    assert_predicate contexts.first, :frozen?
    request = OAuth::Request.new(method: "POST", url: server.endpoints.fetch("token"), body: "abc")

    assert_equal 413, server.call(request).status
    broken = Object.new
    broken.define_singleton_method(:error) { |_| raise IOError }

    assert_nil OAuth::AuthorizationServer.new(**@base, logger: broken).send(:log_failure, "test")
  end

  def test_resource_and_exchange_adapter_options
    policy = ->(**) { :truthy }
    assert_raises(ArgumentError) { OAuth::AuthorizationServer.new(**@base, max_actor_depth: 9) }
    assert_raises(ArgumentError) { OAuth::AuthorizationServer.new(**@base, on_exchange: ->(_) {}) }
    assert_raises(ArgumentError) do
      OAuth::AuthorizationServer.new(**@base, resource_policy: policy, resource_indicators: [])
    end
    server = OAuth::AuthorizationServer.new(**@base, resource_policy: policy, client_credentials: true)
    error = assert_raises(OAuth::Error) { server.send(:check_resource, @client, @user, nil, nil, "client_credentials") }

    assert_equal "invalid_target", error.code
  end

  def test_signed_subject_expiry
    key = OAuth::SigningKey.generate
    options = @base.merge(token_exchange: ->(*) { true }, clock: Kit::ManualClock.new(now: Time.at(1000)))
    assert_raises(ArgumentError) do
      OAuth::AuthorizationServer.new(**options, allow_missing_subject_expiry_for_issuer: "")
    end
    projections = [nil, { "exp" => 4_102_444_800 }]
    SharedInputs.vector("subject-expiry").fetch("cases").each do |row|
      if row["blank"]
        refute row.fetch("accepted")
        assert_raises(ArgumentError) do
          OAuth::AuthorizationServer.new(**options, allow_missing_subject_expiry_for_issuer: row.fetch("allow"))
        end
        next
      end

      claims = row.fetch("claims")
      value = key.sign(claims, type: "at+jwt")
      projections.each do |stored|
        server = OAuth::AuthorizationServer.new(**options, signing_keys: [key],
                                                           allow_missing_subject_expiry_for_issuer: row["allow"])
        token = OAuth::Token.new(access_token: value, client: @client, user: @user, claims: stored)
        check = -> { server.send(:check_delegation, token, { "sub" => "app" }) }
        if row.fetch("accepted")
          assert_nil check.call, row.fetch("name")
        else
          error = assert_raises(OAuth::Error, row.fetch("name"), &check)
          assert_equal "invalid_request", error.code
        end
      end
    end
  end

  def test_signed_and_stored_actor_restrictions_both_apply
    key = OAuth::SigningKey.generate
    server = OAuth::AuthorizationServer.new(**@base, token_exchange: ->(*) { true }, signing_keys: [key])
    %i[signature signed stored].each do |blocked|
      subject = blocked == :signed ? "other" : "app"
      claims = { "exp" => 4_102_444_800, "may_act" => { "sub" => subject } }
      signed = blocked == :signature ? OAuth::Secret.new("invalid.signed.token") : key.sign(claims, type: "at+jwt")
      stored = { "may_act" => { "sub" => blocked == :stored ? "other" : "app" } }
      token = OAuth::Token.new(access_token: signed, client: @client, user: @user, claims: stored)

      error = assert_raises(OAuth::Error) { server.send(:check_delegation, token, { "sub" => "app" }) }
      assert_equal "invalid_request", error.code
    end
  end

  def test_exchange_observer_and_storage_adapter
    events = []
    observer = lambda do |event|
      events << event
      raise IOError
    end
    grant = "urn:ietf:params:oauth:grant-type:token-exchange"
    type = "urn:ietf:params:oauth:token-type:access_token"
    gateway = @client.with(grant_types: [grant])
    server = OAuth::AuthorizationServer.new(**@base, token_exchange: lambda { |context|
      context.frozen? && context.fetch(:client) == gateway
    }, on_exchange: observer)
    params = { "subject_token_type" => type, "subject_token" => "example" }
    @tokens.save(OAuth::Token.new(access_token: OAuth::Secret.new("example"), client: @client, user: @user,
                                  access_token_expires_at: @clock.now + 50))

    server.send(:issue_exchange, gateway, params, nil, nil)
    assert_raises(OAuth::Error) { server.send(:issue_exchange, gateway, params.merge("subject_token" => "missing"), nil, nil) }
    assert_equal(%i[issued refused], events.map { |event| event.fetch(:outcome) })
    assert events.all?(&:frozen?)
    refute_includes events.first.keys, :subject_token
  end

  def test_replay_during_actor_readback_is_an_invalid_grant
    verifier = OAuth::Crypto.random_token
    actor = { "sub" => "support", "client_id" => "console" }
    @codes.save(OAuth::AuthorizationCode.new(code: OAuth::Secret.new("code"), expires_at: @clock.now + 60,
                                             client: @client, user: @user, actor: actor,
                                             challenge: OAuth::Crypto.challenge(verifier), challenge_method: "S256"))
    params = { "grant_type" => "authorization_code", "code" => "code", "code_verifier" => verifier.expose }
    request = OAuth::Request.new(method: "POST", url: "#{ISSUER}/token")
    redeem = -> { assert_raises(OAuth::Error) { @server.send(:issue, request, @client, "none", params) }.code }
    replayed = nil
    issued = nil
    read = @tokens.method(:get_token)
    @tokens.define_singleton_method(:get_token) do |value|
      unless issued
        issued = value
        replayed = redeem.call
      end
      read.call(value)
    end

    _, logged = capture_io { assert_equal "invalid_grant", redeem.call }

    assert_match(/gone when read back/, logged)
    assert_equal "invalid_grant", replayed
    assert_nil read.call(issued)
  end

  def test_dpop_binding_is_read_back_from_storage
    jkt = "J" * 43
    verifier = OAuth::DpopVerifier.new(replay: OAuth::MemoryDpopReplayStore.new(clock: @clock), clock: @clock)
    verifier.define_singleton_method(:verify) { |*, **| jkt }
    client = @client.with(id: "bound", grant_types: %w[authorization_code refresh_token client_credentials])
    @clients.add(client)
    server = OAuth::AuthorizationServer.new(**@base, refresh_token: true, client_credentials: true, dpop: verifier,
                                                     authorization_code: true, codes: @codes, login: ->(*) {})
    request = OAuth::Request.new(method: "POST", url: "#{ISSUER}/token", headers: [%w[dpop proof]])
    reads = { get_token: @tokens.method(:get_token), get_refresh_token: @tokens.method(:get_refresh_token) }
    faults = {}
    issued = nil
    reads.each do |name, read|
      @tokens.define_singleton_method(name) do |value|
        issued = value if name == :get_token
        token = read.call(value)
        next token if value.start_with?("parent")

        next token if token.nil? || faults[name].nil?
        next if faults[name] == :gone

        token.dup.tap { |copy| copy.instance_variable_set(:@confirmation, faults[name]) }
      end
    end

    unbound = {}
    rekeyed = { "jkt" => "K" * 43 }
    [["refresh_token", nil, nil, nil], ["refresh_token", unbound, nil, "server_error"],
     ["refresh_token", rekeyed, nil, "server_error"], ["refresh_token", nil, rekeyed, "server_error"],
     ["refresh_token", nil, unbound, "server_error"], ["refresh_token", :gone, :gone, "invalid_grant"],
     ["refresh_token", :gone, unbound, "server_error"], ["client_credentials", unbound, nil, "server_error"],
     ["authorization_code", nil, nil, nil], ["authorization_code", :gone, :gone, "invalid_grant"],
     ["client_credentials", :gone, nil, "server_error"]].each_with_index do |(grant, access, refresh, code), index|
      faults.replace(get_token: access, get_refresh_token: refresh)
      @tokens.save_refresh_token(OAuth::RefreshToken.new(
                                   access_token: OAuth::Secret.new("parent-access-#{index}"), client: client, user: @user,
                                   refresh_token: OAuth::Secret.new("parent-#{index}"), family_id: "family-#{index}",
                                   family_created_at: @clock.now, confirmation: { "jkt" => jkt }
                                 ))
      proof = OAuth::Crypto.random_token
      @codes.save(OAuth::AuthorizationCode.new(code: OAuth::Secret.new("code-#{index}"), expires_at: @clock.now + 60,
                                               client: client, user: @user, challenge_method: "S256",
                                               challenge: OAuth::Crypto.challenge(proof)))
      params = { "grant_type" => grant, "refresh_token" => "parent-#{index}", "code" => "code-#{index}",
                 "code_verifier" => proof.expose }
      issue = -> { server.send(:issue, request, client, "client_secret_basic", params) }
      if code
        capture_io { assert_equal code, assert_raises(OAuth::Error, &issue).code }
        assert_nil reads.fetch(:get_token).call(issued)
      else
        assert_equal 200, issue.call.status
        refute_nil reads.fetch(:get_token).call(issued)
      end
    end

    faults.replace(get_token: :gone)
    @tokens.define_singleton_method(:revoke) { |*, **| raise IOError }
    @tokens.save_refresh_token(OAuth::RefreshToken.new(access_token: OAuth::Secret.new("parent-last"), client: client,
                                                       user: @user, refresh_token: OAuth::Secret.new("parent-end"),
                                                       family_id: "end", family_created_at: @clock.now))
    params = { "grant_type" => "refresh_token", "refresh_token" => "parent-end" }
    capture_io do
      error = assert_raises(OAuth::Error) { server.send(:issue, request, client, "client_secret_basic", params) }
      assert_equal "invalid_grant", error.code, "a failed revocation keeps the answer"
    end
  end

  def test_login_hook_rejects_ruby_truthiness_and_incomplete_records
    request = OAuth::AuthenticationRequest.new("max_age" => "0")

    refute request.satisfied_by?({ "reauthenticated" => "false", "auth_time" => @clock.now.to_i }, clock: @clock)
    refute request.satisfied_by?({ "reauthenticated" => true }, clock: @clock)
    refute request.satisfied_by?({ "reauthenticated" => true, "auth_time" => Float::NAN }, clock: @clock)
    assert_raises(OAuth::Error) { OAuth::AuthenticationRequest.new("prompt" => :login) }
    assert_raises(OAuth::Error) { OAuth::AuthenticationRequest.new("max_age" => 60) }
  end

  def test_store_callbacks_never_receive_serialization_placeholders
    calls = Queue.new
    methods = %i[get get_token get_refresh_token get_revoked_refresh_token get_by_device_code get_authenticated]
    [@tokens, @codes, @devices, @users].each do |store|
      methods.each do |method|
        store.define_singleton_method(method) { |*| calls << method }
      end
    end
    placeholder = OAuth::Secret::REDACTED
    server = OAuth::AuthorizationServer.new(**@base, password: true)
    params = { "grant_type" => "password", "username" => "name", "password" => placeholder }
    client = @client.with(grant_types: ["password"])
    request = OAuth::Request.new(method: "POST", url: "#{ISSUER}/token")

    assert_raises(OAuth::Error) { server.send(:issue, request, client, "none", params) }
    assert_raises(OAuth::Error) { @server.send(:verify_code, @client, "none", { "code" => placeholder }, nil) }
    assert_raises(OAuth::Error) { @server.send(:poll_device, @client, { "device_code" => placeholder }) }
    assert_raises(OAuth::Error) { @server.send(:lookup_refresh, @client, { "refresh_token" => placeholder }) }
    assert_raises(OAuth::Error) { @server.send(:read_subject, placeholder, nil) }
    [true, false].each do |revoke|
      @server.send(:inspect_token, @client, "client_secret_basic", { "token" => placeholder }, revoke: revoke)
    end
    reader = OAuth::CombinedTokenReader.new(jwt: @tokens, introspection: @tokens)

    assert_nil reader.get_token(placeholder)
    assert_predicate calls, :empty?
  end

  def test_client_authentication_service_boundary
    calls = []
    client = @client
    @clients.define_singleton_method(:get_authenticated) do |id, password|
      calls << [id, password.nil?]
      client
    end
    headers = [["content-type", "application/x-www-form-urlencoded"]]
    form = ->(body) { OAuth::Request.new(method: "POST", url: "#{ISSUER}/extension", body: body, headers: headers) }
    pair = @server.authenticate_client(form.call("client_id=app&client_secret="))

    assert_predicate pair, :frozen?
    assert_equal [@client, "none"], pair
    assert_equal [["app", true]], calls
    assert_raises(OAuth::Error) { @server.authenticate_client(form.call("client_id=app&client_secret=%5BREDACTED%5D")) }
    headers << ["authorization", OAuth::Basic.encode("app", OAuth::Secret.new("fixture"))]
    assert_raises(OAuth::Error) { @server.authenticate_client(form.call("client_id=another")) }
    assert_raises(OAuth::Error) { @server.authenticate_client(form.call("client_assertion_type=example")) }
    assert_equal 1, calls.size

    client = @client.with(id: 42, token_endpoint_auth_method: "client_secret_basic")
    error = assert_raises(OAuth::Error) { @server.authenticate_client(form.call("client_id=app")) }
    assert_equal "server_error", error.code
    @clients.define_singleton_method(:get_authenticated) { |*| raise IOError }
    error = assert_raises(OAuth::Error) { @server.authenticate_client(form.call("client_id=app")) }
    assert_instance_of IOError, error.cause
  end

  def test_local_adapter_refuses_other_origins_and_navigations
    adapter = @server.local_transport
    targets = @server.endpoints

    assert_predicate targets, :frozen?
    assert_predicate targets.fetch("token"), :frozen?
    [targets.fetch("authorization"), targets.fetch("endSession"), "#{ISSUER}/unknown", "#{ISSUER}/token",
     "#{ISSUER}.other.example/jwks", "#{ISSUER}/jwks#fragment"].each do |url|
      assert_raises(OAuth::TransportError) { adapter.call(OAuth::Request.new(method: "GET", url: url)) }
    end
    request = OAuth::Request.new(method: "GET", url: targets.fetch("metadata"))
    assert_raises(ArgumentError) { adapter.call(request, timeout: 0) }
    assert_raises(OAuth::ResponseTooLarge) { adapter.call(request, max_bytes: 1) }
    assert_equal @server.call(request).body, adapter.call(request).body
  end

  def test_revocation_callbacks_and_ruby_store_clock
    [false, -1, Float::INFINITY, Float::NAN].each do |seconds|
      assert_raises(ArgumentError) { OAuth::AuthorizationServer.new(**@base, replay_grace_seconds: seconds) }
    end
    assert_raises(ArgumentError) { OAuth::AuthorizationServer.new(**@base, on_token_reuse: "event") }
    events = []
    callback = lambda do |event|
      events << event
      raise IOError
    end
    server = OAuth::AuthorizationServer.new(**@base, refresh_token: true, replay_grace_seconds: 2,
                                                     on_token_reuse: callback, on_code_reuse: callback,
                                                     on_rotated_out_revocation: callback)
    pair = lambda do |index|
      OAuth::RefreshToken.new(client: @client, user: @user, family_id: "family", family_created_at: @clock.now,
                              access_token: OAuth::Secret.new("access-#{index}"),
                              refresh_token: OAuth::Secret.new("refresh-#{index}"))
    end
    original = pair.call(1)
    @tokens.save_refresh_token(original)
    @tokens.rotate(original, pair.call(2))
    previous = @tokens.get_revoked_refresh_token("refresh-1")

    assert server.send(:within_replay_grace?, previous, "family")
    server.send(:revoke_predecessor, @client, "refresh-1", reuse: true)

    assert_empty events
    @clock.advance(milliseconds: 3000)

    refute server.send(:within_replay_grace?, previous, "family")
    server.send(:revoke_predecessor, @client, "refresh-1", reuse: true)

    assert_predicate events.first, :frozen?
    assert_equal %i[client family_id family_revoked user], events.first.keys.sort
    assert events.first[:family_revoked]
    server.send(:revoke_predecessor, @client, "refresh-1", reuse: false)

    refute events.last[:family_revoked]
    @tokens.define_singleton_method(:revoke_code) { |*, **| true }
    server.send(:replay_code, @client, "fixture", "verifier")

    assert_equal %i[client code_hash], events.last.keys.sort
    assert_equal OAuth::Crypto.sha256("fixture"), events.last[:code_hash]
  end

  def test_logout_hook_preserves_cookie_fields_and_owns_only_the_current_session
    target = "https://app.example/done?state=prior"
    @clients.add(@client.with(id: "web", post_logout_redirect_uris: [target]))
    key = OAuth::SigningKey.generate
    cookies = ["session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT", "csrf=; Max-Age=0"]
    fields = cookies.map { |cookie| ["set-cookie", cookie] } + [["location", "https://ignored.example"]]
    contexts = []
    hook = lambda do |context|
      contexts << context
      { refused: context[:subject] != "user", headers: fields }
    end
    options = @base.merge(signing_keys: [key], end_session: hook, client_credentials: true)
    assert_raises(ArgumentError) { OAuth::AuthorizationServer.new(**options, logout: -> {}) }
    server = OAuth::AuthorizationServer.new(**options)
    claims = { "sub" => "user", "aud" => %w[app web], "iss" => ISSUER, "exp" => 1 }
    request = lambda do |type|
      params = URI.encode_www_form(client_id: "web", id_token_hint: key.sign(claims, type: type).expose, state: "new",
                                   post_logout_redirect_uri: target, logout_hint: "untrusted")
      OAuth::Request.new(method: "GET", url: "#{ISSUER}/end_session?#{params}")
    end
    response = server.call(request.call("JWT"))

    assert_equal cookies, response.values("set-cookie")
    assert_equal ["https://app.example/done?state=new"], response.values("location")
    assert_equal "user", contexts.last.fetch(:subject)
    assert_equal "untrusted", contexts.last.fetch(:logout_hint)
    assert_predicate contexts.last, :frozen?
    refused = server.call(request.call("at+jwt"))

    assert_nil contexts.last.fetch(:subject)
    assert_equal 204, refused.status
    assert_empty refused.values("set-cookie")
    assert_nil refused.header("location")
  end

  def test_grant_configuration
    assert_raises(ArgumentError) do
      OAuth::AuthorizationServer.new(**@base, extra_grants: { "authorization_code" => ->(*) {} })
    end
    assert_raises(ArgumentError) { OAuth::AuthorizationServer.new(**@base, authorization_code: true) }
    assert_raises(ArgumentError) { OAuth::AuthorizationServer.new(**@base, device_code: true) }
    assert_raises(ArgumentError) { OAuth::AuthorizationServer.new(**@base, tokens: Object.new, refresh_token: true) }
    assert_raises(ArgumentError) { OAuth::AuthorizationServer.new(**@base, users: nil, password: true) }
    assert_raises(ArgumentError) { OAuth::AuthorizationServer.new(**@base, issuer: "http://example.org") }
    assert_raises(ArgumentError) { OAuth::ResourceServer.new(token_reader: @tokens, clock_skew_seconds: -1) }
    assert_raises(ArgumentError) { OAuth::ResourceServer.new(token_reader: @tokens, realm: "invalid\n") }
    assert_raises(ArgumentError) { OAuth::ResourceServer.new(token_reader: @tokens, max_token_body_bytes: 0) }
    assert_raises(ArgumentError) { OAuth::ResourceServer.new(token_reader: @tokens, error_format: :unknown) }
    assert_raises(ArgumentError) { OAuth::DpopVerifier.new(replay: nil) }
  end

  def test_refuses_and_revokes_a_code_when_storage_loses_the_thumbprint
    @clients.add(@client.with(id: "web", redirect_uris: ["https://app.example/cb"]))
    proof = OAuth::DpopVerifier.new(replay: OAuth::MemoryDpopReplayStore.new(clock: @clock), clock: @clock)
    server = OAuth::AuthorizationServer.new(**@base, authorization_code: true, codes: @codes, dpop: proof,
                                                     login: ->(*) { { "user" => "user", "approve" => :approve } })
    read = @codes.method(:get)
    issued = nil
    @codes.define_singleton_method(:get) do |value|
      issued = value
      read.call(value).dup.tap { |code| code.instance_variable_set(:@dpop_jkt, nil) }
    end
    body = URI.encode_www_form(client_id: "web", redirect_uri: "https://app.example/cb", state: "state",
                               response_type: "code", code_challenge: "A" * 43, code_challenge_method: "S256",
                               dpop_jkt: "A" * 43)
    request = OAuth::Request.new(method: "POST", url: "#{ISSUER}/authorize", body: body,
                                 headers: [["content-type", "application/x-www-form-urlencoded"]])
    fields = URI.decode_www_form(URI.parse(server.call(request).header("location")).query).to_h

    assert_equal "server_error", fields["error"]
    refute fields.key?("code")
    refute_nil issued
    assert_nil read.call(issued)
  end

  def test_interaction_blocks_receive_policy_filtered_scope
    @clients.add(@client.with(id: "web", redirect_uris: ["https://app.example/cb"]))
    policy = OAuth::TokenPolicy.new(clock: @clock).dup
    def policy.accepted_scope(**)
      Udibo::OAuth2::Scope.parse("read")
    end
    page = OAuth::Response.new(status: 200, body: "approval")
    action = page
    login = { "user" => "user" }
    consent = lambda do |client:, user:, scope:, authentication:, **|
      assert_equal "web", client.id
      assert_same @user, user
      assert_equal "read", scope.to_s
      assert_equal ["mfa"], authentication.acr_values
      action
    end
    server = OAuth::AuthorizationServer.new(**@base, authorization_code: true, codes: @codes, policy: policy,
                                                     login: ->(*) { login }, consent: consent)
    query = URI.encode_www_form(client_id: "web", response_type: "code", state: "example", acr_values: "mfa",
                                code_challenge: "A" * 43, code_challenge_method: "S256",
                                redirect_uri: "https://app.example/cb", scope: "read write")
    request = OAuth::Request.new(method: "GET", url: "#{ISSUER}/authorize?#{query}")

    assert_same page, server.call(request)
    action = OAuth::Scope.parse("read write")
    response = server.call(request)
    code = URI.decode_www_form(URI.parse(response.header("location")).query).to_h.fetch("code")

    assert_equal "read", @codes.get(code).scope.to_s
    login = page

    assert_same page, server.call(request)
    assert_raises(ArgumentError) { OAuth::AuthorizationServer.new(**@base, consent: true) }
  end

  def test_ruby_grant_and_policy_callbacks
    name = "urn:example:application-grant"
    @clients.add(@client.with(id: "custom", grant_types: [name], token_endpoint_auth_method: "client_secret_post"),
                 secret: OAuth::Secret.new("test-secret"))
    policy = OAuth::TokenPolicy.new(clock: @clock).dup
    def policy.accepted_scope(scope:, **)
      scope & Udibo::OAuth2::Scope.new(["read"])
    end

    handler = lambda do |client, method, params|
      assert_equal "custom", client.id
      assert_equal "client_secret_post", method
      refute params.key?("client_secret")
      @user
    end
    server = OAuth::AuthorizationServer.new(**@base, extra_grants: { name => handler }, policy: policy)
    body = URI.encode_www_form(client_id: "custom", client_secret: "test-secret", grant_type: name, scope: "read write")
    request = OAuth::Request.new(method: "POST", url: "#{ISSUER}/token", body: body,
                                 headers: [["content-type", "application/x-www-form-urlencoded"]])

    assert_equal "read", JSON.parse(server.call(request).body).fetch("scope")
  end

  def test_protocol_configuration
    defaults = SharedInputs.spec("defaults").fetch("defaults")

    defaults.each { |row| assert_equal row.fetch("value"), OAuth::DEFAULTS.fetch(row.fetch("name")) }
    endpoints = SharedInputs.spec("endpoints").fetch("endpoints")
    endpoints.each do |row|
      request = OAuth::Request.new(method: "DELETE", url: ISSUER + row.fetch("path"))
      response = @server.call(request)

      assert_equal 405, response.status
      assert_equal row.fetch("methods"), response.header("allow").split(", ")
    end
    metadata = SharedInputs.spec("metadata")

    assert_equal metadata.fetch("grant_type_order"), OAuth::AuthorizationServer::BUILT_IN_GRANT_TYPES
    request = OAuth::Request.new(method: "GET", url: "#{ISSUER}/.well-known/oauth-authorization-server")
    actual = JSON.parse(@server.call(request).body)
    enabled = %w[authorization_code_grant challenge_methods device_authorization]
    metadata.fetch("fields").each do |row|
      name = row.fetch("name")

      assert_equal (row.fetch("when") - enabled).empty?, actual.key?(name), name
      assert_equal row.fetch("value"), actual[name] if actual.key?(name) && row.key?("value")
    end

    assert_equal metadata.fetch("grant_type_order") & @client.grant_types, actual.fetch("grant_types_supported")
  end

  SharedInputs.spec("exchange").fetch("outcomes").each do |row|
    row.fetch("grants").each do |grant, rule|
      define_method("test_#{grant}_#{row.fetch('outcome')}") do
        device = grant == "device_code"
        request = exchange_request(device)
        events = []
        watch(@devices, :revoke, events) if device
        watch(@codes, :revoke, events) unless device
        watch(@tokens, :revoke_code, events)
        simulate(device ? :exchange_device_code : :exchange_code, row.fetch("outcome"))
        response = @server.call(request)
        expected = rule.fetch("error")
        if expected.nil?
          assert_equal 200, response.status
          assert JSON.parse(response.body).key?("access_token")
        else
          if expected == "store"
            expected = row.fetch("outcome").include?("server_error") ? "temporarily_unavailable" : "invalid_grant"
          end

          assert_equal expected, JSON.parse(response.body).fetch("error")
          assert_equal rule.fetch("consume"), events.include?(:revoke)
          assert_equal rule.fetch("replay_check") == true, events.include?(:revoke_code)
          if response.status >= 500
            @clock.advance(milliseconds: 6000)

            assert_equal 200, @server.call(request).status
          end
        end
      end
    end
  end

  private

  def watch(service, name, events)
    original = service.method(name)
    service.define_singleton_method(name) do |*args, **options|
      events << name
      original.call(*args, **options)
    end
  end

  def simulate(operation, outcome)
    original = @tokens.method(operation)
    failed = false
    @tokens.define_singleton_method(operation) do |value, **options|
      return original.call(value, **options) if failed || outcome == "exchanged"

      failed = true
      error = OAuth::Error.new(code: outcome.include?("server_error") ? "temporarily_unavailable" : "invalid_grant")
      case outcome
      when "claimed" then OAuth::CodeExchange.new(:claimed)
      when "refused", "refused_server_error" then OAuth::CodeExchange.new(:refused, error: error)
      when "failed_client_error", "failed_server_error" then raise error
      when "failed_other" then raise RuntimeError.new("wrapped"), cause: error
      else raise ArgumentError, "unknown outcome"
      end
    end
  end

  def exchange_request(device)
    data = { client: @client, user: @user, expires_at: @clock.now + 600 }
    code = OAuth::Secret.new("presented")
    if device
      @devices.save(OAuth::DeviceAuthorization.new(**data, device_code: code, user_code: OAuth::Secret.new("user-code")))
      params = { grant_type: DEVICE, device_code: code.expose }
    else
      verifier = OAuth::Secret.new("p" * 43)
      @codes.save(OAuth::AuthorizationCode.new(**data, code: code, challenge: OAuth::Crypto.challenge(verifier),
                                                       challenge_method: "S256"))
      params = { grant_type: "authorization_code", code: code.expose, code_verifier: verifier.expose }
    end
    OAuth::Request.new(method: "POST", url: "#{ISSUER}/token",
                       headers: [["content-type", "application/x-www-form-urlencoded"]],
                       body: URI.encode_www_form(params.merge(client_id: @client.id)))
  end
end
