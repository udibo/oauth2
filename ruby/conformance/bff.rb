# frozen_string_literal: true

require_relative "server"

# Serve browser scenarios with a transport limited to the runner's two origins.
class BffHarness < ServerHarness
  CONFIG = %w[issuer client_id client_secret scope origin api_upstream api_prefix default_return_to
              refresh_skew_seconds rp_initiated_logout cookie csrf session_store backchannel_logout resolve_user].freeze

  def initialize
    super
    reset_browser
  end

  def call(env)
    app, origin = @lock.synchronize { [@app, @public_origin || @origin] }
    path = env.fetch("PATH_INFO")
    if path.start_with?("/__conformance/")
      request = OAuth::Rack.request(env, origin: origin)
      return @lock.synchronize { control(path, request) }
    end
    return reply(503, { "error" => "not_seeded" }) unless app

    OAuth::Rack::Endpoint.new(app, origin: origin).call(env)
  rescue StandardError
    reply(400, { "error" => "invalid_request", "error_description" => "invalid BFF request" })
  end

  private

  def reset_browser
    @clock = Kit::ManualClock.new(now: Time.at(1_767_225_600))
    @public_origin = nil
    @app = nil
  end

  def control(path, request)
    return reply(200, { "language" => "ruby", "role" => "bff" }) if path == "/__conformance/info" && request.method == "GET"
    raise ArgumentError unless request.method == "POST"

    case path
    when "/__conformance/bff/reset" then reset_browser
    when "/__conformance/bff/configure" then configure(JSON.parse(request.body, freeze: true))
    when "/__conformance/clock" then return super
    else raise ArgumentError
    end
    [204, {}, []]
  end

  def configure(data)
    raise ArgumentError unless (data.keys - CONFIG).empty?

    cookie = data.fetch("cookie", {})
    csrf = data.fetch("csrf", {})
    store = data.fetch("session_store", "memory")
    resolve = data["resolve_user"]
    raise ArgumentError unless %w[cookie memory].include?(store)
    raise ArgumentError unless (cookie.keys - %w[same_site secure]).empty? && (csrf.keys - ["enabled"]).empty?
    raise ArgumentError unless (data.fetch("backchannel_logout", {}).keys - %w[max_body_bytes replay]).empty?
    raise ArgumentError if resolve && (resolve.keys != ["sub"] || resolve["sub"].to_s.empty?)

    allowed = data.values_at("issuer", "api_upstream").compact.map do |url|
      uri = URI.parse(url)
      raise ArgumentError unless uri.hostname == "127.0.0.1"

      uri.origin
    end
    http = OAuth::NetHttpTransport.new(allow_private_network: true)
    transport = lambda do |request, **options|
      raise OAuth::TransportError unless allowed.include?(URI.parse(request.url).origin)

      http.call(request, **options)
    end
    origin = data.fetch("origin", @origin)
    settings = data.slice("scope", "api_upstream", "api_prefix", "default_return_to", "backchannel_logout",
                          "refresh_skew_seconds", "rp_initiated_logout").transform_keys(&:to_sym)
    settings[:client_secret] = OAuth::Secret.new(data["client_secret"]) if data["client_secret"]
    settings[:cookie_secret] = OAuth::Secret.new("BFF conformance testing secret 0001") if store == "cookie"
    settings[:resolve_user] = ->(_claims) { resolve } if resolve
    settings[:secure] = cookie["secure"] if cookie.key?("secure")
    settings[:same_site] = cookie["same_site"] if cookie.key?("same_site")
    settings[:csrf] = csrf["enabled"] if csrf.key?("enabled")
    @app = OAuth::Bff.new(**settings, issuer: data.fetch("issuer"), client_id: data.fetch("client_id"),
                                      origin: origin, clock: @clock, transport: transport, allow_insecure_endpoints: true)
    @public_origin = origin
  end
end

if $PROGRAM_NAME == __FILE__
  port = 0
  watch = false
  OptionParser.new do |parser|
    parser.on("--port PORT", Integer) { |value| port = value }
    parser.on("--exit-with-stdin") { watch = true }
  end.parse!
  app = BffHarness.new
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
