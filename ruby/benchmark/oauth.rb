# frozen_string_literal: true

require "base64"
require "benchmark"
require "udibo/oauth2"
require "udibo/oauth2/testing"
require "udibo/oauth2/identity"

# Manual OAuth benchmarks with isolated fixtures for each batch.
module Speed
  O = Udibo::OAuth2
  ISS = "https://auth.example.com"
  API = "https://api.example.com"
  USER = Data.define(:id).new("user-1")
  APP = Data.define(:id, :grant_types, :token_endpoint_auth_method, :redirect_uris,
                    :post_logout_redirect_uris, :id_token_signed_response_alg, :access_token_format, :audience,
                    :dpop_bound_access_tokens, :access_token_signed_response_alg).new(
                      "client-1", %w[authorization_code refresh_token
                                     client_credentials], "client_secret_basic", ["#{API}/cb"], [],
                      nil, "opaque", nil, false, nil
                    )
  CASES = %w[bearer signature dpop code refresh credentials cookie missing broken expired password load memory].freeze

  module_function

  def grant(name, count)
    client = { client: APP, secret: O::Secret.new("secret"), owner_user_id: USER.id }
    issuer = O::Testing::MemoryAuthorizationServer.new(issuer: ISS, users: [{ user: USER }], clients: [client])
    headers = [["content-type", "application/x-www-form-urlencoded"],
               ["authorization", "Basic #{Base64.strict_encode64('client-1:secret')}"]]
    requests = Array.new(count) do
      value = O::Crypto.random_token
      fields = { grant_type: "client_credentials" }
      if name == "code"
        verifier = O::Crypto.random_token
        code = O::AuthorizationCode.new(code: value, expires_at: O::Clock.new.now + 600, client: APP, user: USER,
                                        challenge: O::Crypto.challenge(verifier), challenge_method: "S256")
        issuer.services.fetch(:codes).save(code)
        fields = { grant_type: "authorization_code", code: value.expose, code_verifier: verifier.expose }
      elsif name == "refresh"
        token = O::RefreshToken.new(client: APP, user: USER, access_token: O::Crypto.random_token,
                                    refresh_token: value, family_id: SecureRandom.uuid, family_created_at: O::Clock.new.now)
        issuer.services.fetch(:tokens).save_refresh_token(token)
        fields = { grant_type: "refresh_token", refresh_token: value.expose }
      end
      O::Request.new(method: "POST", url: issuer.server.endpoints.fetch("token"), headers: headers,
                     body: URI.encode_www_form(fields))
    end
    lambda do |i|
      response = issuer.server.call(requests[i])
      raise "grant failed #{response.status}" unless response.status == 200
    end
  end

  def resource(name, count)
    key = O::SigningKey.generate
    proof = O::SigningKey.generate
    now = O::Clock.new.now.to_i
    claims = { "iss" => ISS, "aud" => API, "sub" => USER.id, "client_id" => APP.id, "iat" => now - 60,
               "exp" => now + (name == "expired" ? -45 : 3600), "jti" => "token-1", "scope" => "read write" }
    claims["cnf"] = { "jkt" => O::Crypto.thumbprint(proof.public_jwk) } if name == "dpop"
    token = key.sign(claims, type: "at+jwt")
    if name == "signature"
      data, _, sig = token.expose.rpartition(".")
      verifier = O.const_get(:JwsKey).new(key.public_jwk, "ES256")
      signature = Base64.urlsafe_decode64(sig)
      return ->(_) { raise unless verifier.verify(data, signature) }
    end
    loads = 0
    transport = lambda do |_, **|
      loads += 1
      raise "unexpected JWKS reload" if loads > 1

      O::Response.new(status: 200, body: JSON.generate(keys: [key.public_jwk]))
    end
    reader = O::JwksTokenReader.new(issuer: ISS, audience: API, jwks_uri: "#{ISS}/jwks", transport: transport,
                                    get_client: ->(_) { APP }, get_user: ->(_) { USER })
    reader.get_token(token.expose)
    raise unless loads == 1

    dpop = O::DpopVerifier.new(replay: O::MemoryDpopReplayStore.new) if name == "dpop"
    server = O::ResourceServer.new(token_reader: reader, dpop: dpop)
    inputs = Array.new(count) do
      headers = case name
                when "missing" then []
                when "broken" then [["authorization", "Bearer broken"]]
                when "dpop"
                  signed = O::Dpop.proof(key: proof, method: "GET", url: "#{API}/", access_token: token)
                  [["authorization", "DPoP #{token.expose}"], ["dpop", signed.expose]]
                else [["authorization", "Bearer #{token.expose}"]]
                end
      O::Request.new(method: "GET", url: "#{API}/", headers: headers)
    end
    expected = { "broken" => "invalid_token", "missing" => "access_denied", "expired" => "invalid_token" }[name]
    lambda do |i|
      raise unless server.authenticate(inputs[i]) && !expected
    rescue O::Error => e
      raise unless e.code == expected
    ensure
      raise unless loads == 1
    end
  end

  def prepare(name, count)
    case name
    when "code", "refresh", "credentials" then grant(name, count)
    when "cookie"
      store = O::BrowserCookies.new(secret: O::Crypto.random_token)
      cookie = store.create({ tokens: { "access_token" => O::Secret.new("access"), "token_type" => "Bearer" },
                              refresh_token: O::Secret.new("refresh"), user: { "sub" => USER.id },
                              created_at: O::Clock.new.now })
      ->(_) { store.update(cookie, store.read(cookie)) }
    when "password"
      hasher = O::Identity::PasswordHasher.new
      ->(_) { hasher.create(O::Secret.new("benchmark")) }
    else resource(name, count)
    end
  end

  def profile(operation, count)
    samples = Hash.new(0)
    last = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    trace = TracePoint.new(:return, :c_return) do |event|
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      samples[[event.defined_class, event.method_id]] += now - last
      last = now
    end
    trace.enable { count.times(&operation) }
    p samples.sort_by { |_, cost| -cost }.first(8)
  end

  def run(name)
    if name == "memory"
      operation = resource("bearer", 1)
      10_000.times { operation.call(0) }
      11.times do |i|
        10_000.times { operation.call(0) } if i.positive?
        GC.start
        p [i * 10_000, GC.stat(:heap_live_slots), ObjectSpace.memsize_of_all]
      end
      return
    end
    count = { "password" => 2, "dpop" => 300, "broken" => 10_000, "missing" => 10_000 }.fetch(name, 1000)
    last = nil
    32.times do |i|
      if name == "load"
        script = 'require "benchmark";puts Benchmark.realtime {require "udibo/oauth2"}'
        current = Array.new(7) { Float(IO.popen([RbConfig.ruby, "-e", script], &:read)) }.sort[3]
      else
        operation = prepare(name, count)
        current = Benchmark.realtime { count.times(&operation) } / count
      end
      puts "#{name} #{current}"
      if i > 1 && ((current / last) - 1).abs < 0.05
        puts "mean #{name} #{2 / (current + last)}"
        profile(prepare(name, [count, 100].min), [count, 100].min) unless name == "load"
        return true
      end
      last = current
    end
    raise "unstable #{name}"
  end
end

require "objspace"
$stdout.sync = true
if $PROGRAM_NAME == __FILE__
  (ARGV.empty? ? Speed::CASES : ARGV).each do |name|
    raise ArgumentError unless Speed::CASES.include?(name)

    Speed.run(name)
  end
end
