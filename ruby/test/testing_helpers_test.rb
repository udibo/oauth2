# frozen_string_literal: true

require_relative "test_helper"
require "udibo/oauth2/identity"
require "udibo/oauth2/testing"

class TestingHelpersTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Kit = OAuth::Testing
  ORIGIN = "https://test.example"

  def test_openssl_credentials_round_trip_through_ruby
    %w[ES256 EdDSA].each do |name|
      device = Kit::TestPasskeyAuthenticator.new(origin: ORIGIN, algorithms: [name], count_signatures: true)
      service = OAuth::Identity::PasskeyService.new(rp_id: "test.example", rp_name: "Test", origins: [ORIGIN])
      enrollment = service.start_registration(user_id: "one", name: "One")
      registration = device.register(enrollment[:options])
      result = service.finish_registration(ceremony_id: enrollment[:ceremony_id], user_id: "one", response: registration)

      assert_equal "registered", result.fetch(:status)
      challenge = service.start_authentication(user_id: "one")
      assertion = device.authenticate(challenge[:options])
      result = service.finish_authentication(ceremony_id: challenge[:ceremony_id], response: assertion)

      assert_equal "verified", result.fetch(:status)
      snapshot = device.credentials.first

      refute snapshot.key?(:key)
      assert_predicate snapshot, :frozen?
      workers = Array.new(4) { Thread.new { device.authenticate(challenge[:options]) } }
      workers.each(&:value)

      assert_equal 2, snapshot[:sign_count]
      assert_equal 6, device.credentials.first[:sign_count]
    end
  end

  def test_credential_configuration
    klass = Kit::TestPasskeyAuthenticator
    assert_raises(ArgumentError) { klass.new(origin: ORIGIN, algorithms: []) }
    device = klass.new(origin: ORIGIN)
    assert_raises(ArgumentError) { device.authenticate({ "rpId" => "other.example", "challenge" => "YQ" }) }
    options = { "rp" => { "id" => "test.example" }, "user" => { "id" => "YQ" },
                "pubKeyCredParams" => [{ "alg" => -8 }] }

    assert_raises(ArgumentError) { device.register(options) }
    assert_raises(ArgumentError) { device.send(:cbor, 65_536) }
    assert_raises(ArgumentError) { device.send(:cbor, nil) }
    assert_equal "190100", device.send(:cbor, 256).unpack1("H*")
  end

  def test_in_process_transport
    user = Data.define(:id).new("alex")
    client = Data.define(:id).new("web")
    fixture = Kit::MemoryAuthorizationServer.new(issuer: ORIGIN, users: [{ user: user }], clients: [{ client: client }])
    request = OAuth::Request.new(method: "GET", url: "#{ORIGIN}/.well-known/oauth-authorization-server")

    assert_same user, fixture.services[:users].get("alex")
    assert_same client, fixture.services[:clients].get("web")
    assert_equal fixture.server.call(request).body, fixture.call(request).body
    assert_raises(OAuth::ResponseTooLarge) { fixture.call(request, max_bytes: 5) }
    assert_raises(ArgumentError) { fixture.call(OAuth::Request.new(method: "GET", url: "#{ORIGIN}.other.example/")) }
  end
end
