# frozen_string_literal: true

require_relative "client"

# In-process Rack host for the shared server scenarios.
class ServerHarness
  OAuth = Udibo::OAuth2
  Kit = OAuth::Testing
  User = Data.define(:id, :username, :claims)
  Client = Data.define(:id, :grant_types, :token_endpoint_auth_method, :redirect_uris, :post_logout_redirect_uris,
                       :id_token_signed_response_alg, :access_token_format, :audience, :dpop_bound_access_tokens,
                       :access_token_signed_response_alg)
  OPTIONS = %w[drop_actor device_code_lifetime device_code_interval require_pkce dpop dpop_nonce resource_indicators
               authorization_code_lifetime access_token_lifetime refresh_token_lifetime
               refresh_replay_grace faults].freeze
  FAULTS = %w[client_lookup token_lookup can_introspect introspection_claims token_policy user_claims].freeze

  def initialize
    @lock = Mutex.new
  end

  def start(port: 0)
    @server = Puma::Server.new(self)
    @server.add_tcp_listener("127.0.0.1", port)
    @origin = "http://127.0.0.1:#{@server.connected_ports.first}"
    @server.run
    @origin
  end

  def stop
    @server.stop(true)
  end

  def call(env)
    path = env.fetch("PATH_INFO")
    if path.start_with?("/__conformance/")
      request = OAuth::Rack.request(env, origin: @origin)
      return @lock.synchronize { control(path, request) }
    end

    server, resource = @lock.synchronize { [@app, path.end_with?("bearer-only") ? @bearer : @resource] }
    return reply(503, { "error" => "not_seeded" }) unless server

    if %w[/__resource /__resource/bearer-only].include?(path)
      endpoint = lambda do |verified|
        token = verified.fetch(OAuth::Rack::Protection::TOKEN)
        reply(200, { "sub" => token.user&.id, "client_id" => token.client.id, "scope" => token.scope&.to_s })
      end
      return OAuth::Rack::Protection.new(endpoint, server: resource, origin: @origin).call(env)
    end
    OAuth::Rack::Endpoint.new(server, origin: @origin).call(env)
  rescue StandardError
    reply(400, { "error" => "invalid_request", "error_description" => "invalid harness request" })
  end

  private

  def reply(status, data)
    [status, { "content-type" => "application/json" }, [JSON.generate(data)]]
  end

  def control(path, request)
    if request.method == "GET" && path == "/__conformance/info"
      return reply(200,
                   { "language" => "ruby", "version" => Gem.loaded_specs.fetch("udibo-oauth2").version.to_s,
                     "features" => [] })
    end
    raise ArgumentError unless request.method == "POST"

    data = JSON.parse(request.body, freeze: true)
    case path
    when "/__conformance/reset"
      @app = nil
      reset(data)
    when "/__conformance/device"
      code = data.fetch("user_code")
      decision = data.fetch("approve")
      if decision == "deny"
        @devices.deny(user_code: code)
      else
        user = @users.get(data.fetch("user", @login["user"]))
        raise ArgumentError unless user

        scope = OAuth::Scope.new(decision) unless decision == "requested"
        @devices.approve(user_code: code, user: user, scope: scope)
      end
    when "/__conformance/login"
      @login = data
    when "/__conformance/clock"
      raise ArgumentError unless data.length == 1

      if data["set"].is_a?(Integer)
        @clock.set(Time.at(data["set"]))
      else
        advance = data.fetch("advance")
        raise ArgumentError unless advance.is_a?(Integer) && advance.positive?

        @clock.advance(milliseconds: advance * 1000)
      end
      return reply(200, { "now" => @clock.now.to_i })
    else
      raise ArgumentError
    end
    [204, {}, []]
  rescue ArgumentError => e
    reply(400,
          { "error" => "invalid_request",
            "error_description" => e.message.start_with?("unsupported option ") ? e.message : "invalid control request" })
  end

  def reset(data)
    options = data.fetch("options", {})
    unknown = options.keys - OPTIONS
    raise ArgumentError, "unsupported option #{unknown.first}" unless unknown.empty?
    raise ArgumentError unless data.fetch("random", "system") == "system"

    @clock = Kit::ManualClock.new(now: Time.at(data.fetch("clock", 1_767_225_600)))
    @login = data.fetch("login", {})
    @faults = options.fetch("faults", {})
    raise ArgumentError unless (@faults.keys - FAULTS).empty?

    @counts = Hash.new(0)
    @fault_lock = Mutex.new
    @users = Kit::MemoryUserService.new
    data.fetch("users", []).each do |u|
      @users.add(User.new(u.fetch("id"), u["username"], u.fetch("claims", {})), username: u["username"],
                                                                                password: u["password"] && OAuth::Secret.new(u["password"]))
    end
    clients = Kit::MemoryClientService.new(users: @users)
    grants = []
    data.fetch("clients", []).each do |c|
      types = c.fetch("grant_types", [])
      grants |= types
      method = c.fetch("token_endpoint_auth_method", c["secret"] ? "client_secret_basic" : "none")
      client = Client.new(c.fetch("id"), types, method, c.fetch("redirect_uris", []),
                          c.fetch("post_logout_redirect_uris", []),
                          c["id_token_signed_response_alg"], c.fetch("access_token_format", "opaque"), c["audience"],
                          c.fetch("dpop_bound_access_tokens", false), c["access_token_signed_response_alg"])
      clients.add(client, secret: c["secret"] && OAuth::Secret.new(c["secret"]), owner_user_id: c["owner_user_id"])
    end
    device = "urn:ietf:params:oauth:grant-type:device_code"
    exchange = "urn:ietf:params:oauth:grant-type:token-exchange"
    raise ArgumentError unless (grants - [device,
                                          exchange] - %w[client_credentials authorization_code refresh_token
                                                         password]).empty?

    codes = Kit::MemoryAuthorizationCodeService.new(users: @users, clients: clients, clock: @clock,
                                                    lifetime_seconds: options.fetch("authorization_code_lifetime", 600))
    @devices = Kit::MemoryDeviceAuthorizationService.new(users: @users, clients: clients, clock: @clock,
                                                         lifetime_seconds: options.fetch("device_code_lifetime", 1800),
                                                         interval_seconds: options.fetch("device_code_interval", 5))
    tokens = Kit::MemoryTokenStore.new(devices: @devices, users: @users, clients: clients, codes: codes, clock: @clock)
    intercept(clients, "client_lookup", :get, :get_authenticated)
    intercept(tokens, "token_lookup", :get_token, :get_refresh_token, :get_revoked_refresh_token)
    case options["drop_actor"]
    when "code" then discard_actor(codes, :get)
    when "token" then discard_actor(tokens, :get_token)
    when nil then nil
    else raise ArgumentError
    end
    policy = OAuth::TokenPolicy.new(clock: @clock,
                                    access_token_lifetime_seconds: options.fetch(
                                      "access_token_lifetime", 3600
                                    ),
                                    refresh_token_lifetime_seconds: options.fetch("refresh_token_lifetime", 1_209_600))
    policy = policy.dup
    intercept(policy, "token_policy", :accepted_scope)
    keys = data.fetch("signing_keys", []).map { |key| OAuth::SigningKey.new(OAuth::Secret.new(JSON.generate(key))) }
    @bearer = OAuth::ResourceServer.new(token_reader: tokens, clock: @clock)
    if options["dpop"]
      nonce = OAuth::Secret.new(SecureRandom.hex(32)) if options["dpop_nonce"]
      proof = OAuth::DpopVerifier.new(replay: OAuth::MemoryDpopReplayStore.new(clock: @clock), clock: @clock,
                                      nonce_key: nonce)
    end
    @resource = OAuth::ResourceServer.new(token_reader: tokens, clock: @clock, dpop: proof)
    @app = OAuth::AuthorizationServer.new(
      issuer: data.fetch("issuer", @origin), allow_insecure_issuer: true, clients: clients, users: @users, tokens: tokens,
      access_token_claims: ->(user, scope, _, _) { claims(user, scope) },
      signing_keys: keys, dpop: proof, resource_indicators: options["resource_indicators"],
      scopes: OAuth::Scope.new(data.fetch("scopes", [])), codes: codes, policy: policy, clock: @clock,
      devices: @devices, device_code: grants.include?(device), verification_uri: "#{@origin}/verify",
      token_exchange: grants.include?(exchange) ? ->(_context) { true } : nil,
      client_credentials: grants.include?("client_credentials"), password: grants.include?("password"),
      authorization_code: grants.include?("authorization_code"), refresh_token: grants.include?("refresh_token"),
      replay_grace_seconds: options.fetch("refresh_replay_grace", 0),
      require_pkce: options.fetch("require_pkce", true),
      login: lambda { |_client, _params|
        @login.merge("auth_time" => @login["auth_time"] || @clock.now.to_i)
      },
      consent: lambda { |**|
        approval = @login.fetch("approve", "requested")
        next OAuth::Scope.new(approval) if approval.is_a?(Array)

        approval == "requested" ? :approve : :deny
      },
      logout: -> { @login = {} }, claims: method(:claims),
      can_introspect: lambda { |_client, _token|
        fault("can_introspect")
        true
      },
      introspection_claims: lambda { |token|
        fault("introspection_claims")
        { "username" => token.user&.username }
      }
    )
  end

  def discard_actor(service, name)
    original = service.method(name)
    service.define_singleton_method(name) do |value|
      record = original.call(value)&.dup
      record&.instance_variable_set(:@actor, nil)
      record&.freeze
    end
  end

  def intercept(service, name, *methods)
    return unless @faults.key?(name)

    harness = self
    methods.each do |operation|
      original = service.method(operation)
      service.define_singleton_method(operation) do |*args, **keywords|
        harness.send(:fault, name)
        original.call(*args, **keywords)
      end
    end
  end

  def fault(name)
    rule = @faults[name]
    return unless rule

    count = @fault_lock.synchronize { @counts[name] += 1 } - rule.fetch("after", 0)
    return if count <= 0 || (rule["times"] && count > rule["times"])
    raise "application failure" if rule["plain"]

    raise OAuth::Error.new(code: rule.fetch("error"), headers: rule.fetch("headers", {}))
  end

  def claims(user, scope, context = nil)
    fault("user_claims")
    fields = []
    fields.push("email", "email_verified") if scope&.include?("email")
    fields.push("name", "given_name", "family_name", "preferred_username", "picture") if scope&.include?("profile")
    user.claims.slice(*fields).merge(context ? context.slice("amr") : {})
  end
end

if $PROGRAM_NAME == __FILE__
  port = 0
  watch = false
  OptionParser.new do |parser|
    parser.on("--port PORT", Integer) { |value| port = value }
    parser.on("--exit-with-stdin") { watch = true }
  end.parse!
  app = ServerHarness.new
  target = app.start(port: port)
  signals = Queue.new
  %w[INT TERM].each { |name| Signal.trap(name) { signals << true } }
  if watch
    Thread.new do
      $stdin.read
      signals << true
    end
  end
  $stdout.sync = true
  puts "Listening on #{target}"
  signals.pop
  app.stop
end
