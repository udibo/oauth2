# frozen_string_literal: true

require_relative "test_helper"
require "yaml"

class PasskeyTest < Minitest::Test
  Id = Udibo::OAuth2::Identity
  Kit = Udibo::OAuth2::Testing::Contracts
  Kit.minitest(self, Kit.passkey_store { Id::MemoryPasskeyStore.new })
  Kit.minitest(self, Kit.passkey_challenge_store { Id::MemoryPasskeyChallengeStore.new })
  OAuth = Udibo::OAuth2
  Verifier = Id.const_get(:WebAuthn)

  def test_authenticator_data
    reader = Verifier.new("example.com", [], [], "preferred", [])
    SharedInputs.vector("passkey-authenticator-data").fetch("cases").each do |row|
      bytes = [row.fetch("authenticator_data")].pack("H*")
      expected = row.dig("expected", "rust")
      if expected["refused"]
        assert_raises(ArgumentError) { reader.parse(bytes) }
      else
        assert_equal expected.fetch("credential_public_key"), reader.parse(bytes).fetch(:public_key).unpack1("H*")
      end
    end
  end

  def test_ceremonies
    vectors = SharedInputs.vector("passkey-ceremonies").fetch("cases")
    spec = SharedInputs.spec("passkeys")
    names = vectors.map { |row| row.fetch("name") }

    assert_empty spec.fetch("rules").flat_map { |rule| rule.fetch("vectors", []) } - names
    assert_equal Verifier::COSE.keys, spec.fetch("algorithms").values.flatten
    vectors.each do |row|
      expected = row.fetch("expected")
      actual = replay(row)

      assert_equal expected, actual.slice(*expected.keys), row.fetch("name")
    end
  end

  private

  def replay(row)
    store = Id::MemoryPasskeyStore.new
    challenges = Id::MemoryPasskeyChallengeStore.new
    party = row.fetch("relying_party")
    clock = OAuth::Testing::ManualClock.new(now: Time.at(1_000_000_000))
    begin
      service = Id::PasskeyService.new(store: store, challenges: challenges, rp_id: party.fetch("id"),
                                       rp_name: "Test", origins: party.fetch("origins"), clock: clock,
                                       user_verification: row.fetch("user_verification"))
    rescue ArgumentError
      return { "configuration_refused" => true }
    end
    handle = OAuth::Secret.new("test ceremony")
    challenge = row.fetch("challenge").transform_keys(&:to_sym)
    challenges.put(handle, challenge.merge(rp_id: party["id"], expires_at_ms: Time.utc(2100).to_i * 1000))
    if row["ceremony"] == "registration"
      result = service.finish_registration(ceremony_id: handle, user_id: row["user_id"], response: row["response"])
      data = { "registered" => result[:status] == "registered" }
    else
      key = row.fetch("stored").transform_keys(&:to_sym)
      store.add(key.merge(public_key: OAuth::Crypto.decode(key[:public_key]), backed_up: false, transports: []), limit: 1)
      result = service.finish_authentication(ceremony_id: handle, response: row["response"])
      data = { "valid" => result[:status] == "verified" }
    end
    return data.merge("reason" => result[:reason]) if result[:reason]

    stored = store.find(result.fetch(:passkey).fetch(:credential_id))
    data.merge(stored.transform_keys(&:to_s)).merge("user_verified" => result[:user_verified],
                                                    "public_key" => OAuth::Crypto.base64url(stored[:public_key]))
  end
end

class WebAuthnAdapterTest < Minitest::Test
  Id = Udibo::OAuth2::Identity
  Cbor = Id.const_get(:Cbor)
  SETTINGS = { rp_id: "example.org", rp_name: "Example", origins: ["https://example.org"].freeze }.freeze

  def test_cbor_primitive_encodings
    assert_equal [false, true, nil, nil], Cbor.new("\x84\xf4\xf5\xf6\xf7").item
    %w[f90000 fa00000000 fb0000000000000000].each do |hex|
      bytes = [hex].pack("H*")

      assert_equal :float, Cbor.new(bytes, minimal: false).item
      assert_raises(ArgumentError) { Cbor.new(bytes).item }
    end
    %w[ff e0 f8 c001 1800 1a0000ffff 1b0020000000000000 9841 a1416101 61ff 62c3a9 5bffffffffffffffff].each do |hex|
      assert_raises(ArgumentError, hex) { Cbor.new([hex].pack("H*")).item }
    end
  end

  def test_client_data_token_binding_status
    verifier = Id.const_get(:WebAuthn).new("example.org", SETTINGS[:origins], [], "preferred", [])
    data = { type: "webauthn.create", challenge: "a", origin: SETTINGS[:origins].first }
    response = { "id" => "YQ", "rawId" => "YQ", "type" => "public-key" }
    read = lambda do |status|
      json = JSON.generate(data.merge(tokenBinding: { status: status }))
      response["response"] = { "clientDataJSON" => Udibo::OAuth2::Crypto.base64url(json) }
      verifier.send(:client, response, "a", "create")
    end

    assert_equal "present", JSON.parse(read.call("present").last).dig("tokenBinding", "status")
    assert_raises(ArgumentError) { read.call("unknown") }
  end

  def test_sign_in_without_a_user_or_key_does_not_share_one_limit_bucket
    service = Id::PasskeyService.new(**SETTINGS)

    11.times { assert service.start_authentication[:options] }
    keyed = Id::PasskeyService.new(**SETTINGS)
    10.times { keyed.start_authentication(rate_limit_key: "a") }

    assert_raises(Id::Error) { keyed.start_authentication(rate_limit_key: "a") }
    assert keyed.start_authentication(rate_limit_key: "b")[:options]
  end

  def test_spec_options
    spec = SharedInputs.spec("passkeys")
    defaults = spec.fetch("defaults").to_h { |item| item.values_at("name", "value") }
    service = Id::PasskeyService.new(**SETTINGS)
    options = service.start_registration(user_id: "sam", name: "Sam").fetch(:options)

    assert_equal defaults.fetch("challenge_ttl") * 1000, options.fetch("timeout")
    assert_equal defaults.fetch("attestation"), options.fetch("attestation")
    assert_equal defaults.fetch("resident_key"), options.dig("authenticatorSelection", "residentKey")
    assert_equal defaults.fetch("registration_user_verification"), options.dig("authenticatorSelection", "userVerification")
    assert_equal defaults.fetch("authentication_user_verification"),
                 service.start_authentication.dig(:options, "userVerification")
    assert_equal defaults.fetch("max_passkeys_per_user"), service.instance_variable_get(:@limit)
    assert_raises(ArgumentError) do
      service.start_registration(user_id: "x" * (defaults.fetch("max_user_handle_bytes") + 1), name: "x")
    end
    assert_equal defaults.fetch("max_name_length"), service.send(:label, "x" * 100).size
  end

  def test_origin_configuration
    %w[https://example.org/ http://example.org https://Example.org https://example.org:443 https://badexample.org
       https://x.example.org:0 https://login.example.org/path].each do |origin|
      assert_raises(ArgumentError, origin) { Id::PasskeyService.new(**SETTINGS, origins: [origin]) }
    end
    assert_raises(ArgumentError) { Id::PasskeyService.new(**SETTINGS, top_origins: ["https://other.org/"]) }
    %w[https://shop.example/ http://shop.example].each do |origin|
      assert_raises(ArgumentError, origin) { Id::PasskeyService.new(**SETTINGS, related_origins: [origin]) }
    end
    assert_raises(ArgumentError) { Id::PasskeyService.new(**SETTINGS, origins: ["https://shop.example"]) }
    Id::PasskeyService.new(**SETTINGS, related_origins: %w[https://shop.example http://tenant.app.localhost:3000])
    assert_raises(ArgumentError) { Id::PasskeyService.new(**SETTINGS, algorithms: ["unknown"]) }
    assert_raises(ArgumentError) { Id::PasskeyService.new(**SETTINGS, origins: "https://example.org") }
    assert_raises(ArgumentError) { Id::PasskeyService.new(**SETTINGS, user_verification: :required) }
    assert_raises(ArgumentError) { Id::PasskeyService.new(**SETTINGS, challenge_ttl_ms: 0) }
    assert_raises(ArgumentError) { Id::PasskeyService.new(**SETTINGS, max_passkeys_per_user: 0) }
  end

  def test_store_capacity
    assert_raises(ArgumentError) { Id::MemoryPasskeyChallengeStore.new(max_entries: 0) }
    store = Id::MemoryPasskeyChallengeStore.new(max_entries: 1)
    first = Udibo::OAuth2::Secret.new("first")
    last = Udibo::OAuth2::Secret.new("last")
    store.put(first, { challenge: "one" })
    store.put(last, { challenge: "two" })

    assert_nil store.take(first)
    assert_equal "two", store.take(last)[:challenge]
  end
end
