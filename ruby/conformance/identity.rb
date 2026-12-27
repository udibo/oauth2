# frozen_string_literal: true

require_relative "server"
require_relative "identity_users"
require "udibo/oauth2/identity"

# Shared identity runner adapter. A fault belongs to a store operation and
# nested calls receive their own recording context.
class IdentityHarness < ServerHarness
  Id = OAuth::Identity
  class BadSeed < StandardError; end
  OPS = {
    "external.start" => %w[redirect_uri scopes prompt], "external.finish" => %w[params transient],
    "external.alter_transient" => %w[transient set],
    "passkeys.start_registration" => %w[user_id name display_name],
    "passkeys.finish_registration" => %w[ceremony_id user_id response name],
    "passkeys.start_authentication" => %w[user_id],
    "passkeys.finish_authentication" => %w[ceremony_id response user_id],
    "passkeys.list" => %w[user_id], "passkeys.rename" => %w[user_id credential_id name],
    "passkeys.remove" => %w[user_id credential_id],
    "request_password_reset" => %w[email], "reset_password" => %w[token password],
    "request_email_verification" => %w[user email], "verify_email" => %w[token session_user],
    "request_account_unlock" => %w[user email], "unlock_account" => %w[token],
    "request_sign_in_link" => %w[email binding], "consume_sign_in_link" => %w[token nonce require_binding],
    "request_sign_in_code" => %w[email], "verify_sign_in_code" => %w[email code],
    "mfa_store.activate" => %w[user secret step], "mfa.start_enrollment" => %w[user issuer account_name],
    "mfa.confirm_enrollment" => %w[user code], "mfa.verify" => %w[user code method],
    "mfa.regenerate_recovery_codes" => %w[user], "mfa.disable" => %w[user], "mfa.status" => %w[user],
    "sign_up" => %w[login email password], "sign_in" => %w[identifier password],
    "users.get" => %w[id], "users.seed" => %w[login email], "users.import" => %w[login email legacy],
    "reset_sign_in_throttle" => %w[identifier],
    "lockout.reserve" => %w[user], "lockout.release" => %w[user], "lockout.reset" => %w[user],
    "lockout.status" => %w[user], "lockout_store.increment" => %w[user at_ms],
    "lockout_store.get" => %w[user at_ms], "lockout_store.size" => [],
    "rate.check" => %w[key], "rate.reset" => %w[key], "rate_store.increment" => %w[key window_ms at_ms],
    "rate_store.size" => []
  }.freeze

  def initialize
    super
    @fault_lock = Mutex.new
    configure("mail" => { "codes" => {} }, "passkeys" => { "rp_id" => "localhost", "rp_name" => "Test",
                                                           "origins" => ["http://localhost"] })
    @available_points = @points.keys.freeze
    reset_identity
  end

  def call(env)
    request = OAuth::Rack.request(env, origin: @origin, max_bytes: 4_194_304)
    @lock.synchronize { control(URI.parse(request.url).path, request) }
  rescue ArgumentError, KeyError, TypeError, JSON::ParserError
    reply(400, error: "invalid_request")
  rescue StandardError
    reply(500, error: "harness_failure")
  end

  private

  def reset_identity
    @clock = Kit::ManualClock.new(now: Time.at(1_000_000_000))
    configure({})
  end

  def now_ms
    (@clock.now.to_r * 1000).floor
  end

  def clock_step(data, validate: false)
    key, value = data.first
    raise ArgumentError unless data.size == 1 && value.is_a?(Integer)

    case key
    when "advance_ms"
      raise ArgumentError unless value.positive?

      @clock.advance(milliseconds: value) unless validate
    when "set_ms"
      @clock.set(Time.at(Rational(value, 1000))) unless validate
    else raise ArgumentError
    end
    now_ms
  end

  def control(path, request)
    if request.method == "GET"
      case path
      when "/__conformance/info"
        return reply(200, language: "ruby", role: "identity", ops: OPS.keys, op_args: OPS,
                          fault_points: @available_points, error_codes: Id::Error::STATUS.keys)
      when "/__conformance/identity/faults" then return reply(200, fired: @fired)
      end
    end
    raise ArgumentError unless request.method == "POST"

    data = request.body.empty? ? {} : JSON.parse(request.body, freeze: true)
    case path
    when "/__conformance/identity/reset" then reset_identity
    when "/__conformance/identity/configure" then configure(data)
    when "/__conformance/identity/faults" then arm(data)
    when "/__conformance/clock" then return reply(200, now_ms: clock_step(data))
    when "/__conformance/identity/call" then return reply(200, answer(data))
    when "/__conformance/identity/batch", "/__conformance/identity/parallel"
      calls = data.fetch("calls")
      if path.end_with?("/parallel")
        raise ArgumentError if calls.size > 256

        threads = calls.map { |item| Thread.new { answer(item).except(:events) } }
        return reply(200, answers: threads.map(&:value))
      end
      return reply(200, answers: calls.map { |item| answer(item) })
    else raise ArgumentError
    end
    [204, {}, []]
  rescue UnknownOperation
    reply(404, error: "unknown_op")
  end

  class UnknownOperation < StandardError; end

  def options(data, allowed, unbounded: 2**52)
    raise ArgumentError unless data.is_a?(Hash) && (data.keys - allowed).empty?

    data.transform_values { |v| v == "unbounded" ? unbounded : v }.transform_keys(&:to_sym)
  end

  def configure(data)
    raise ArgumentError unless (data.keys - %w[password lockout rate_limit faults rate_limits log_only
                                               failed_sign_in_floor_ms resolver legacy mfa mail passkeys external]).empty?

    @points = {}
    lock = data.fetch("lockout", {})
    store = options(lock.fetch("store", {}), %w[ttl_ms max_entries], unbounded: nil)
    @locks = Id::MemoryLockoutStore.new(clock: @clock, **store)
    wrap(@locks, "lockout_store", %i[get increment lock release clear])
    config = options(lock.except("store"), %w[max_attempts lock_duration_ms])
    @lockout = Id::Lockout.new(clock: @clock, store: @locks, **config)
    @rates = Id::MemoryRateLimitStore.new
    wrap(@rates, "rate_store", %i[increment reset])
    @rate = Id::RateLimiter.new(clock: @clock, store: @rates, **options(data.fetch("rate_limit", {}), %w[limit window_ms]))
    accounts(data)
    factors(data.fetch("mfa", {}))
    @passkeys = data["passkeys"] && passkeys(data["passkeys"])
    configure_external(data["external"])
    arm(data.fetch("faults", {}))
  end

  def passkeys(data)
    store = Id::MemoryPasskeyStore.new
    challenges = Id::MemoryPasskeyChallengeStore.new
    wrap(store, "passkey_store", %i[list find add record_use rename remove])
    wrap(challenges, "challenge_store", %i[put take])
    fields = %w[rp_id rp_name origins top_origins related_origins user_verification max_passkeys_per_user
                challenge_ttl_ms algorithms log_only]
    config = options(data.except("rate_limit"), fields)
    config[:rate_limiter] = limiter(data["rate_limit"]) if data["rate_limit"]
    Id::PasskeyService.new(**config, store: store, challenges: challenges, clock: @clock, events: method(:capture_event))
  end

  def passkey_call(operation, args)
    settings = args.transform_keys(&:to_sym)
    settings[:ceremony_id] = OAuth::Secret.new(args["ceremony_id"]) if args["ceremony_id"]
    case operation
    when "passkeys.start_registration", "passkeys.start_authentication"
      result = if operation == "passkeys.start_registration"
                 @passkeys.start_registration(**settings)
               else
                 @passkeys.start_authentication(**settings)
               end
      result.merge(ceremony_id: result[:ceremony_id].expose)
    when "passkeys.finish_registration", "passkeys.finish_authentication"
      result = if operation == "passkeys.finish_registration"
                 @passkeys.finish_registration(**settings)
               else
                 @passkeys.finish_authentication(**settings)
               end
      result[:passkey] ? result.merge(passkey: result[:passkey].except(:public_key)) : result
    when "passkeys.list" then { passkeys: @passkeys.list(args["user_id"]).map { |item| item.except(:public_key) } }
    when "passkeys.rename" then { renamed: @passkeys.rename(args["user_id"], args["credential_id"], args["name"]) }
    when "passkeys.remove" then { removed: @passkeys.remove(args["user_id"], args["credential_id"]) }
    end
  end

  def factors(data)
    @factors = Id::MemoryMfaStore.new
    wrap(@factors, "mfa_store", %i[get confirm rotate_recovery advance spend_recovery disable])
    totp = options(data.fetch("totp", {}), %w[algorithm digits period_ms])
    if totp.key?(:period_ms)
      raise ArgumentError unless (totp[:period_ms] % 1000).zero?

      totp[:period_seconds] = totp.delete(:period_ms) / 1000
    end
    args = options(data.except("totp", "rate_limit"), %w[log_only recovery_code_count])
    args[:rate_limiter] = limiter(data["rate_limit"]) if data.key?("rate_limit")
    @mfa = Id::MfaService.new(clock: @clock, store: @factors, totp: Id::Totp.new(**totp),
                              events: method(:capture_event), **args)
  end

  def configure_external(config)
    @attempts = {}
    @external_error = nil
    @external = nil
    return unless config

    @connection = OAuth::NetHttpTransport.new(allow_private_network: true)
    @upstream = config.fetch("upstream").transform_values do |target|
      uri = URI.parse(target)
      raise ArgumentError unless uri.hostname == "127.0.0.1" && uri.scheme == "http" && !uri.userinfo

      uri.origin
    end
    names = %w[provider issuer client_id client_secret scopes max_transient_age_ms authorization_endpoint token_endpoint
               userinfo_endpoint require_iss uses_pkce scope_separator authorization_params azp team_id key_id private_key
               audience]
    settings = options(config.except("upstream"), names)
    %i[private_key client_secret].each do |key|
      settings[key] = OAuth::Secret.new(settings[key]) if settings.key?(key)
    end
    settings[:profile_mapper] = method(:mapped_profile) if settings[:provider] == "oauth2"
    @external = Id::ExternalAuthFlow.new(clock: @clock, transport: method(:upstream), **settings)
  rescue Id::ExternalError => e
    @external_error = e
  end

  def mapped_profile(profile:, tokens:)
    raise TypeError unless tokens.fetch("access_token").is_a?(OAuth::Secret)

    data = profile
    identifier = data["id"]
    identifier = identifier.to_s if identifier.is_a?(Integer) && identifier.abs <= (2**53) - 1
    fields = data.slice("name", "given_name", "family_name", "picture", "email", "email_verified")
    fields.merge("subject" => identifier)
  end

  def upstream(request, **limits)
    uri = URI.parse(request.url)
    base = @upstream[uri.host]
    unless base
      (recording[:unmapped] ||= []) << uri.host
      raise OAuth::TransportError
    end
    headers = request.headers + [["x-forwarded-host", uri.host]]
    local = OAuth::Request.new(method: request.method, url: base + uri.request_uri, headers: headers, body: request.body)
    @connection.call(local, **limits)
  end

  def external_call(operation, args)
    raise @external_error if @external_error

    case operation
    when "external.start"
      result = @external.start(**args.transform_keys(&:to_sym))
      uri = URI.parse(result[:url].expose)
      query = URI.decode_www_form(uri.query).group_by(&:first).transform_values do |pairs|
        pairs.size == 1 ? pairs.first.last : pairs.map(&:last)
      end
      handle = SecureRandom.hex(16)
      @attempts[handle] = @external.restore_transient(@external.stored_transient(result[:transient]))
      { url: { origin: uri.origin, path: uri.path, query: query }, transient: handle }
    when "external.finish"
      @external.finish(params: args["params"], transient: @attempts.fetch(args["transient"]))
    when "external.alter_transient"
      stored = JSON.parse(@attempts.fetch(args["transient"]).expose)
      handle = SecureRandom.hex(16)
      @attempts[handle] = OAuth::Secret.new(JSON.generate(stored.merge(args["set"])))
      { transient: handle }
    end
  end

  def accounts(data)
    @users = IdentityUsers.new
    wrap(@users, "users", %i[create find_by_identifier find_by_email email_of get_credential set_credential
                             replace_credential reset_credential mark_email_verified get_legacy_credential
                             clear_legacy_credential])
    @passwords = Id::PasswordHasher.new(**options(data["password"] || {}, %w[iterations]))
    args = options(data.slice("log_only", "failed_sign_in_floor_ms"), %w[log_only failed_sign_in_floor_ms])
    args[:lockout] = @lockout if data.key?("lockout")
    limits = data.fetch("rate_limits", {})
    raise ArgumentError unless (limits.keys - %w[default sign_in]).empty?

    config = limits["sign_in"] || limits["default"]
    args[:rate_limiter] = limiter(config) if config
    if data.key?("legacy")
      settings = options(data["legacy"], %w[id])
      args[:legacy_verifiers] = { settings.fetch(:id, "pbkdf2") => Id::LegacyVerifier.new(:pbkdf2) }
    end
    args[:resolver] = resolver(data["resolver"]) if data.key?("resolver")
    service = Id::Service
    if data.key?("mail")
      service = Id::MailService
      mail = data.fetch("mail")
      raise ArgumentError unless (mail.keys - ["codes"]).empty?

      args[:clock] = @clock
      args[:tokens] = Id::MemoryTokenFlowStore.new
      wrap(args[:tokens], "token_store", %i[save get mark_consumed delete_by_subject replace_pending])
      if mail.key?("codes")
        args.merge!(options(mail["codes"], %w[digits ttl_ms max_attempts]))
        args[:otp] = Id::MemoryOtpStore.new
        wrap(args[:otp], "otp_store", %i[create find_active record_attempt consume invalidate_by_id invalidate])
      end
      @points["delivery.send"] = true
      args[:delivery] = method(:deliver)
      args[:mail_limiter] = limiter(limits["default"]) if limits["default"]
    end
    @service = service.new(users: @users, passwords: @passwords, **args, events: method(:capture_event),
                           sleeper: ->(seconds) { recording[:waited_ms] += (seconds * 1000).round })
  end

  def deliver(message)
    fire("delivery.send")
    recording[:outbox] << message.transform_values { |v| v.is_a?(OAuth::Secret) ? v.expose : v }
  end

  def capture_event(event)
    recording[:events] << event
  end

  def limiter(config)
    Id::RateLimiter.new(clock: @clock, store: @rates, **options(config, %w[limit window_ms]))
  end

  def resolver(config)
    kind = config.fetch("returns")
    keys = { "create" => %w[password], "existing" => %w[login], "none" => [], "not_checked" => [], "fail" => [] }
    raise ArgumentError unless config.keys.sort == (keys.fetch(kind) + ["returns"]).sort

    lambda do |name, password|
      case kind
      when "create"
        if password.matches?(config["password"])
          @users.create({ login: name, email: name.include?("@") ? name : "" }, @passwords.create(password))
        end
      when "existing" then @users.find_by_identifier(config["login"])
      when "fail" then raise "resolver unavailable"
      when "not_checked" then raise Id::PasswordNotChecked
      end
    end
  end

  def seed(args)
    legacy = OAuth::Secret.new(args["legacy"]) if args["legacy"]
    user = @users.insert({ login: args["login"], email: args["email"] }, nil, legacy)
    { user_id: user.id }
  rescue Id::Error
    raise BadSeed
  end

  def account_info(user)
    row = @users.snapshot(user)
    credential = row[:credential]
    if credential
      params = { algorithm: credential.algorithm, iterations: credential.iterations }
      params[:settings] = credential.settings if credential.settings
    end
    { has_credential: !credential.nil?, credential_params: params, legacy: !row[:legacy].nil?, verified: row[:verified] }
  end

  def arm(faults)
    faults.each do |point, f|
      raise ArgumentError unless @points.key?(point) && (f.keys - %w[plain error refuse after times before optional]).empty?
      raise ArgumentError if f.key?("error") && !Id::Error::STATUS.key?(f["error"])
      raise ArgumentError if f.key?("refuse") && point != "lockout_store.lock"

      f.fetch("before", []).each do |step|
        if step.keys == ["clock"]
          clock_step(step["clock"], validate: true)
        else
          raise ArgumentError unless step.keys.sort == %w[args call] && OPS.key?(step["call"])

          validate_call(step["call"], step["args"])
        end
      end
    end
    @faults = faults
    @hits = Hash.new(0)
    @fired = faults.transform_values { 0 }
  end

  def wrap(store, prefix, methods)
    methods.each do |name|
      method = store.method(name)
      point = "#{prefix}.#{name}"
      @points[point] = true
      hit = -> { fire(point) }
      store.define_singleton_method(name) do |*args, **kwargs|
        method.call(*args, **kwargs) unless hit.call
      end
    end
  end

  def fire(point)
    fault = @faults[point]
    active = Thread.current[:identity_active] ||= []
    return unless fault && !active.include?(point)

    @fault_lock.synchronize do
      @hits[point] += 1
      return if @hits[point] <= fault.fetch("after", 0) || @fired[point] >= fault.fetch("times", Float::INFINITY)

      @fired[point] += 1
    end
    active.push(point)
    begin
      fault.fetch("before", []).each do |step|
        if step.key?("clock")
          clock_step(step["clock"])
        else
          operation = step["call"]
          recording[:before_answers] << answer("op" => operation, "args" => step["args"]).merge(op: operation)
        end
      end
    ensure
      active.pop
    end
    raise "store unavailable" if fault["plain"]
    raise Id::Error, fault["error"] if fault["error"]

    fault["refuse"]
  end

  def recording
    Thread.current.fetch(:identity_answer)
  end

  def validate_call(operation, args)
    raise UnknownOperation unless OPS.key?(operation)
    raise ArgumentError unless args.keys.sort == OPS[operation].sort

    args.each do |name, value|
      next if %w[binding nonce session_user].include?(name) && value.nil?

      next if %w[params set response].include?(name) && value.is_a?(Hash)
      next if name == "scopes" && (value.nil? || (value.is_a?(Array) && value.all?(String)))
      next if name == "prompt" && value.nil?
      raise ArgumentError if %w[params set response scopes].include?(name)
      next if name == "user_id" && value.nil? && operation.end_with?("_authentication")
      next if name == "display_name" && value.nil?
      next if name == "name" && value.nil? && operation == "passkeys.finish_registration"

      if name == "require_binding"
        raise ArgumentError unless [true, false].include?(value)
      elsif name == "method"
        raise ArgumentError unless [nil, "totp", "recovery"].include?(value)
      elsif name.end_with?("_ms") || name == "step"
        raise ArgumentError unless value.is_a?(Integer)
      else
        raise ArgumentError unless value.is_a?(String)
      end
    end
  end

  def answer(data)
    prior = Thread.current[:identity_answer]
    operation, args = data.values_at("op", "args")
    validate_call(operation, args)
    result = { events: [], outbox: [], waited_ms: 0, before_answers: [] }
    Thread.current[:identity_answer] = result
    begin
      result[:ok] = dispatch(operation, args)
    rescue BadSeed
      raise ArgumentError
    rescue Id::ExternalError => e
      result[:error] = { code: e.code, message: e.message }
    rescue Id::Error => e
      result[:error] = { code: e.code, status: e.status, retry_after_ms: e.retry_after_ms }.compact
    rescue StandardError
      result[:error] = { code: "unexpected" }
    end
    result.merge(now_ms: now_ms)
  ensure
    Thread.current[:identity_answer] = prior
  end

  def dispatch(operation, args)
    return external_call(operation, args) if operation.start_with?("external.")

    user, key, at = args.values_at("user", "key", "at_ms")
    return passkey_call(operation, args) if operation.start_with?("passkeys.")

    case operation
    when "request_password_reset"
      @service.request_password_reset(args["email"])
      {}
    when "reset_password"
      { user_id: @service.reset_password(token: OAuth::Secret.new(args["token"]), password: OAuth::Secret.new(args["password"])) }
    when "request_email_verification"
      @service.request_email_verification(user_id: user, email: args["email"])
      {}
    when "verify_email" then @service.verify_email(OAuth::Secret.new(args["token"]), session_user_id: args["session_user"])
    when "request_account_unlock"
      @service.request_account_unlock(user_id: user, email: args["email"])
      {}
    when "unlock_account" then @service.unlock_account(OAuth::Secret.new(args["token"]))
    when "request_sign_in_link"
      @service.request_sign_in_link(args["email"], binding: args["binding"])
      {}
    when "consume_sign_in_link"
      nonce = OAuth::Secret.new(args["nonce"]) if args["nonce"]
      @service.consume_sign_in_link(OAuth::Secret.new(args["token"]), nonce: nonce, require_binding: args["require_binding"])
    when "request_sign_in_code"
      @service.request_sign_in_code(args["email"])
      {}
    when "verify_sign_in_code"
      @service.verify_sign_in_code(email: args["email"], code: OAuth::Secret.new(args["code"]))
    when "mfa_store.activate"
      secret = OAuth::Secret.new(args["secret"])
      @factors.stage(user, secret)
      { activated: @factors.confirm(user, secret, args["step"], []) }
    when "mfa.start_enrollment"
      @mfa.start_enrollment(user, issuer: args["issuer"], account_name: args["account_name"]).transform_values(&:expose)
    when "mfa.confirm_enrollment"
      codes = @mfa.confirm_enrollment(user, OAuth::Secret.new(args["code"]))
      { confirmed: !codes.nil?, recovery_codes: Array(codes).map(&:expose) }
    when "mfa.verify"
      @mfa.verify(user, OAuth::Secret.new(args["code"]), method: args["method"]&.to_sym)
    when "mfa.regenerate_recovery_codes"
      { recovery_codes: @mfa.regenerate_recovery_codes(user).map(&:expose) }
    when "mfa.disable"
      @mfa.disable(user)
      {}
    when "mfa.status" then { status: @mfa.enrollment_status(user) }
    when "users.seed", "users.import" then seed(args)
    when "users.get" then account_info(args["id"])
    when "sign_up"
      profile = { login: args["login"], email: args["email"] }
      { user_id: @service.sign_up(profile: profile, password: OAuth::Secret.new(args["password"])).id }
    when "sign_in"
      { user_id: @service.sign_in(identifier: args["identifier"], password: OAuth::Secret.new(args["password"]))&.id }
    when "reset_sign_in_throttle"
      @service.reset_sign_in_throttle(args["identifier"])
      {}
    when "lockout.reserve" then @lockout.reserve_attempt(user)
    when "lockout.status" then @lockout.status(user)
    when "lockout.release"
      @lockout.release_attempt(user)
      {}
    when "lockout.reset"
      @lockout.reset(user)
      {}
    when "lockout_store.increment" then @locks.increment(user, now_ms: at)
    when "lockout_store.get" then @locks.get(user, now_ms: at)
    when "lockout_store.size" then { size: @locks.size }
    when "rate.check" then @rate.check(key)
    when "rate.reset"
      @rate.reset(key)
      {}
    when "rate_store.increment" then @rates.increment(key, window_ms: args["window_ms"], now_ms: at)
    when "rate_store.size" then { size: @rates.size }
    else raise UnknownOperation
    end
  end
end

if $PROGRAM_NAME == __FILE__
  port = 0
  watch = false
  OptionParser.new do |parser|
    parser.on("--port PORT", Integer) { |value| port = value }
    parser.on("--exit-with-stdin") { watch = true }
  end.parse!
  app = IdentityHarness.new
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
