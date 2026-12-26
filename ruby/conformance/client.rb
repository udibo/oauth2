# frozen_string_literal: true

require "udibo/oauth2"
require "udibo/oauth2/testing"
require "puma"
require "optparse"

# Local runner adapter. Only the loopback control response unwraps credentials.
class ClientHarness
  OAuth = Udibo::OAuth2
  CONFIG = %w[issuer client_id client_secret token_endpoint_auth_method redirect_uri dpop timeout_ms
              allow_private_network endpoints].freeze

  def initialize
    @lock = Mutex.new
    reset
  end

  def call(env)
    request = OAuth::Rack.request(env, origin: "http://127.0.0.1")
    raise ArgumentError unless request.method == "POST"

    path = URI.parse(request.url).path
    data = request.body.empty? ? {} : JSON.parse(request.body)
    result = @lock.synchronize { dispatch(path, data) }
    reply(200, result)
  rescue OAuth::Error => e
    reply(400, { "error" => e.code, "error_description" => e.description })
  rescue StandardError
    reply(400, { "error" => "client_error", "error_description" => "client operation failed" })
  end

  def start(port: 0)
    @server = Puma::Server.new(self)
    @server.add_tcp_listener("127.0.0.1", port)
    @thread = @server.run
    "http://127.0.0.1:#{@server.connected_ports.first}"
  end

  def stop
    @server.stop(true)
  end

  private

  def reset
    @clock = OAuth::Testing::ManualClock.new(now: Time.at(1_767_225_600))
    @client = nil
    {}
  end

  def configure(data)
    raise ArgumentError unless (data.keys - CONFIG).empty?

    endpoints = data["endpoints"]
    if endpoints
      raise ArgumentError unless (endpoints.keys - %w[authorization token jwks device_authorization]).empty?

      endpoints.fetch_values("authorization", "token", "jwks")
    end
    @refresh = OAuth::MemoryRefreshTokenStorage.new
    @client = OAuth::DirectClient.new(auth_request_storage: OAuth::MemoryAuthRequestStorage.new,
                                      refresh_token_storage: @refresh,
                                      issuer: data.fetch("issuer"), client_id: data.fetch("client_id"),
                                      redirect_uri: data["redirect_uri"],
                                      client_secret: data["client_secret"] && OAuth::Secret.new(data["client_secret"]),
                                      token_endpoint_auth_method: data["token_endpoint_auth_method"], endpoints: endpoints,
                                      clock: @clock,
                                      allow_private_network: data.fetch("allow_private_network", true),
                                      allow_insecure_endpoints: true,
                                      dpop: data.fetch("dpop", false),
                                      timeout_seconds: data.fetch("timeout_ms", 10_000).fdiv(1000))
    {}
  end

  def dispatch(path, data)
    if path == "/__conformance/clock"
      raise ArgumentError unless data.size == 1

      if data["set"].is_a?(Integer)
        @clock.set(Time.at(data["set"]))
      else
        @clock.advance(milliseconds: data.fetch("advance") * 1000)
      end
      return {}
    end
    raise ArgumentError unless path.start_with?("/__conformance/client/")

    case path.delete_prefix("/__conformance/client/")
    when "reset" then reset
    when "configure" then configure(data)
    when "authorize" then { "url" => @client.authorize(scope: data["scope"], extra: data.fetch("extra", {})) }
    when "callback" then @client.callback(data.fetch("url"))
    when "refresh" then @client.refresh(scope: data["scope"])
    when "logout"
      @client.logout
      { "cleared" => @refresh.get.nil? }
    when "revoke"
      @client.revoke(token_type_hint: data.fetch("token_type_hint"))
      {}
    when "request"
      response = @client.request(method: data.fetch("method"), url: data.fetch("url"), body: data.fetch("body", ""))
      { "status" => response.status, "headers" => response.headers.to_h, "body" => parse_body(response.body) }
    when "device_authorize" then @client.device_authorize(scope: data["scope"])
    when "device_poll"
      interval = data.fetch("interval", 5)
      raise ArgumentError unless interval.is_a?(Integer) && interval.positive?

      @client.poll_device_token(device_code: OAuth::Secret.new(data.fetch("device_code")), interval: interval) do |seconds|
        @clock.advance(milliseconds: (seconds * 1000).ceil)
      end
    else raise ArgumentError
    end
  end

  def parse_body(body)
    JSON.parse(body)
  rescue JSON::ParserError
    body.dup.force_encoding("UTF-8").scrub
  end

  def reply(status, result)
    fields = result.transform_values { |value| value.is_a?(OAuth::Secret) ? value.expose : value }
    [status, { "content-type" => "application/json", "cache-control" => "no-store" }, [JSON.generate(fields)]]
  end
end

if $PROGRAM_NAME == __FILE__
  port = 0
  watch = false
  OptionParser.new do |parser|
    parser.on("--port PORT", Integer) { |value| port = value }
    parser.on("--exit-with-stdin") { watch = true }
  end.parse!
  app = ClientHarness.new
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
