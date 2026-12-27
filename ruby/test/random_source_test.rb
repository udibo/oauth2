# frozen_string_literal: true

require_relative "test_helper"

class RandomSourceTest < Minitest::Test
  OAuth = Udibo::OAuth2

  def test_opaque_tokens_and_otp_use_the_configured_source
    source = Object.new
    def source.uuid = "fixture"
    def source.hex(size) = "0" * (2 * size)
    def source.random_number(_limit) = 42

    tokens = OAuth::TokenGenerator.new(random: source)
    client = Data.define(:id).new("app")

    assert tokens.generate_access_token(client: client).matches?("fixture")
    assert tokens.generate_refresh_token(client: client, user: client).matches?("fixture")

    codes = OAuth::Identity::EmailOtpService.new(random: source)
    codes.request(email: "a@example.org", purpose: "signin") do |code, _, id|
      assert code.matches?("000042")
      assert_equal "0" * 32, id
    end
  end

  def test_passkeys_draw_separate_challenge_and_handle
    sizes = []
    source = Object.new
    source.define_singleton_method(:urlsafe_base64) do |size|
      sizes << size
      SecureRandom.urlsafe_base64(size)
    end
    service = OAuth::Identity::PasskeyService.new(random: source, rp_id: "example.org", rp_name: "Example",
                                                  origins: ["https://example.org"])
    service.start_registration(user_id: "alice", name: "Alice")

    assert_equal [32, 32], sizes
  end
end
