# frozen_string_literal: true

require "udibo/oauth2/testing"
require "udibo/oauth2/identity"

# Replay public format invariants with generated, synthetic input. No network,
# account data or deployed keys participate in a run.
module ParserProperties
  OAuth = Udibo::OAuth2
  CLOCK = OAuth::Testing::ManualClock.new(now: Time.at(1_800_000_000))
  KEY = OAuth::SigningKey.generate.public_jwk
  TARGET = "https://issuer.example/token"

  module_function

  def scope(text)
    begin
      value = OAuth::Scope.parse(text)
    rescue ArgumentError
      return
    end
    intersection = value & value
    raise "scope round trip" unless OAuth::Scope.parse(value.to_s).to_a == value.to_a && intersection == value
  end

  def basic_auth(text)
    parsed = OAuth::Basic.parse(text)
    return unless parsed

    id, secret = parsed
    copy = OAuth::Basic.parse(OAuth::Basic.encode(id, secret))
    raise "basic round trip" unless copy && copy.first == id && copy.last.expose == secret.expose
  end

  def form(text)
    parser = OAuth.const_get(:HttpBoundary)
    begin
      fields = parser.parameters(text)
    rescue OAuth::Error
      return
    end

    raise "form round trip" unless parser.parameters(URI.encode_www_form(fields)) == fields
  end

  def jwt(text)
    claims = OAuth::Jwt.verify(text, key: KEY, algorithm: "ES256", clock: CLOCK)
    raise "unexpected claims" unless claims.nil? || claims.is_a?(Hash)
  end

  def dpop(text)
    return unless text.ascii_only? && !/[[:cntrl:]]/.match?(text)

    proof = OAuth::Request.new(method: "POST", url: TARGET, headers: [["dpop", text]])
    replay = OAuth::MemoryDpopReplayStore.new(clock: CLOCK)
    OAuth::DpopVerifier.new(replay: replay, clock: CLOCK).verify(proof)
  rescue OAuth::Error => e
    raise unless e.code == "invalid_dpop_proof"
  end

  def redirect_uri(text)
    registered = ["https://app.example/cb", "http://127.0.0.1/cb", "https://*.example.org/cb"]
    result = OAuth::RedirectUri.match(registered, text)
    raise "unregistered result" if result && !registered.include?(result)
  end

  def passkey(bytes)
    reader = OAuth::Identity.const_get(:Cbor).new(bytes)
    reader.item
    reader.finish
  rescue ArgumentError
    # Incomplete or invalid CBOR is outside the accepted data model.
  end

  def phc(text)
    value = OAuth::Identity::LegacyVerifier.parse_phc(text)
    raise "missing PHC identifier" if value && value.fetch("id").empty?
  end

  def cookies(text)
    value = OAuth.const_get(:Browser).cookie(text, "session")
    raise "cookie encoding" if value && !value.valid_encoding?
  end

  def problem_details(bytes)
    problem = Udibo::HttpError.parse(status: 400, body: bytes)
    round_trip = Udibo::HttpError.parse(status: 400, body: JSON.generate(problem.to_h, max_nesting: 256))
    raise "problem status changed" unless round_trip.status == problem.status
  end
end

target = ENV.fetch("PARSER")
property = ParserProperties.public_method(target)
run = lambda do |bytes|
  input = bytes.dup.force_encoding("UTF-8")
  property.call(input) if %w[passkey problem_details form].include?(target) || input.valid_encoding?
  0
end
Ruzzy.fuzz(run)
