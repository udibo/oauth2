# frozen_string_literal: true

require_relative "test_helper"

class TokenPolicyTest < Minitest::Test
  Model = Data.define(:id)
  Kit = Udibo::OAuth2::Testing::Contracts
  Policy = Udibo::OAuth2::TokenPolicy
  CLOCK = Udibo::OAuth2::Testing::ManualClock.new(now: Time.at(42))
  OPTIONS = { client: Model.new("app"), user: Model.new("owner"), clock: CLOCK }.freeze
  Kit.minitest(self, Kit.token_policy(**OPTIONS) { Policy.new(clock: CLOCK, refresh_token_max_lifetime_seconds: 2_000_000) })
  Kit.minitest(self, Kit.token_generator(**OPTIONS) { Udibo::OAuth2::TokenGenerator.new })

  def test_deadline_and_binding_reach_generator_before_signing
    deliveries = []
    generator = Udibo::OAuth2::TokenGenerator.new
    generator.define_singleton_method(:generate_access_token) do |**args|
      deliveries << args
      super(**args)
    end
    grant = Udibo::OAuth2::Grant.new(allow_refresh_token: true, clock: CLOCK, generator: generator)
    deadline = CLOCK.now + 5
    token = grant.generate_token(**OPTIONS.except(:clock), family_expires_at: deadline, jkt: "binding")

    assert_equal deadline, deliveries.first.fetch(:expires_at)
    assert_equal deadline, token.refresh_token_expires_at
    assert_equal "binding", deliveries.first.dig(:extensions, "confirmation", "jkt")
    assert_raises(Udibo::OAuth2::Error) { grant.generate_token(**OPTIONS.except(:clock), family_expires_at: CLOCK.now) }
    assert_equal 1, deliveries.size
  end

  def test_grant_construction
    grant = Udibo::OAuth2::Grant
    methods = grant.service_requirements(extra: { users: [:get], tokens: [:save] })

    assert_equal [:save], methods.fetch(:tokens)
    assert_equal [:get], methods.fetch(:users)
    assert_raises(ArgumentError) { grant.new(allow_refresh_token: "no") }
    assert_raises(ArgumentError) { grant.binding_extensions(jkt: "") }
  end

  def test_configuration
    assert_raises(ArgumentError) { Policy.new(refresh_token_max_lifetime_seconds: 50) }
    assert_raises(ArgumentError) { Policy.new(access_token_lifetime_seconds: nil) }
    assert_raises(ArgumentError) { Policy.new(refresh_token_lifetime_seconds: -1) }
    assert_nil Policy.new.refresh_token_family_expires_at(client: OPTIONS[:client], family_created_at: CLOCK.now)
  end
end
