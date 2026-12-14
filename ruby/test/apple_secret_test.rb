# frozen_string_literal: true

require_relative "test_helper"

class AppleSecretTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Factory = OAuth::Identity::AppleClientSecret
  ConfigurationError = OAuth::Identity::ExternalError

  def setup
    @clock = OAuth::Testing::ManualClock.new(now: Time.at(42))
    key = OpenSSL::PKey::EC.generate("prime256v1")
    @settings = { team_id: "team", client_id: "app", key_id: "key", private_key: OAuth::Secret.new(key.private_to_pem),
                  clock: @clock, expires_in: 100, renew_before: 10 }
  end

  def test_concurrent_renewal
    factory = Factory.new(**@settings)
    first = factory.call
    @clock.advance(milliseconds: 89_000)

    assert_same first, factory.call
    @clock.advance(milliseconds: 1000)
    workers = Array.new(8) { Thread.new { factory.call } }
    values = workers.map(&:value)

    refute_same first, values.first
    assert_equal 1, values.map(&:object_id).uniq.size
    refute_same values.first, factory.generate
    assert_same values.first, factory.call
    @clock.set(Time.at(1))

    refute_same values.first, factory.call
  end

  def test_configuration_errors
    [0, -1, Factory::MAX_TTL + 1, 1.5].each do |ttl|
      assert_raises(ConfigurationError) { Factory.new(**@settings, expires_in: ttl) }
    end
    assert_raises(ConfigurationError) { Factory.new(**@settings, team_id: "") }
    assert_raises(ConfigurationError) { Factory.new(**@settings, private_key: OAuth::Secret.new("invalid")).call }
    wrong = OpenSSL::PKey::EC.generate("secp384r1")
    assert_raises(ConfigurationError) do
      Factory.new(**@settings, private_key: OAuth::Secret.new(wrong.private_to_pem)).generate
    end
  end
end
