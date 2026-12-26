# frozen_string_literal: true

require_relative "test_helper"

class JwtGeneratorTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Generator = OAuth::JwtTokenGenerator
  Model = Data.define(:id)
  App = Data.define(:id, :access_token_format, :access_token_signed_response_alg, :id_token_signed_response_alg)

  def setup
    @clock = OAuth::Testing::ManualClock.new(now: Time.at(42))
    @client = App.new("app", "jwt", nil, "ES256")
    @options = { signing_keys: OAuth::StaticSigningKeyProvider.new([OAuth::SigningKey.generate]),
                 issuer: "https://issuer.example", clock: @clock }
  end

  def test_generator_kit
    kit = OAuth::Testing::Contracts.token_generator(client: @client, user: Model.new("owner"), clock: @clock) do
      Generator.new(**@options)
    end

    kit.each_value { |check| assert check.call }
  end

  def test_claims_callback_configuration
    generator = Generator.new(**@options, user_claims: ->(*) { { wrong_key_type: true } })

    assert_raises(OAuth::Error) { generator.generate_access_token(client: @client, user: Model.new("user")) }
    assert_raises(ArgumentError) { Generator.new(**@options, lifetime_seconds: 0) }
    assert_raises(ArgumentError) { Generator.new(**@options, max_token_bytes: -1) }
    assert_raises(ArgumentError) { Generator.new(**@options, issuer: "") }
    assert_raises(ArgumentError) { Generator.new(**@options, signing_keys: nil) }
    limited = Generator.new(**@options, max_token_bytes: 10)

    assert_raises(OAuth::Error) { limited.generate_access_token(client: @client) }
    assert_instance_of OAuth::Secret, limited.generate_access_token(client: @client.with(access_token_format: "opaque"))
  end

  def test_size_configuration
    result = OAuth.check_client_token_sizes(@client, **@options, scope: "read")

    assert_equal "ES256", result.fetch(:id_token).fetch(:alg)
    assert_operator result.fetch(:access_token).fetch(:bytes), :>, 0
    assert_raises(ArgumentError) { OAuth.check_client_token_sizes(@client, **@options, max_id_token_bytes: 0) }
    assert_raises(ArgumentError) { OAuth.check_client_token_sizes(@client, **@options, max_id_token_bytes: 1) }
    assert_raises(ArgumentError) do
      OAuth.check_client_token_sizes(@client, **@options, id_token: false, max_access_token_bytes: 1)
    end
  end
end
