# frozen_string_literal: true

require_relative "test_helper"

class TimeOptionsTest < Minitest::Test
  OAuth = Udibo::OAuth2

  def test_old_names_point_to_seconds
    cases = [
      [OAuth::DirectClient, { issuer: "https://issuer.example", client_id: "app" }, :timeout],
      [OAuth::BffClient, { origin: "https://app.example" }, :timeout],
      [OAuth::ResourceServer, { token_reader: Object.new }, :clock_skew],
      [OAuth::AuthorizationCodeService, {}, :lifetime],
      [OAuth::TokenPolicy, {}, :access_token_lifetime],
      [OAuth::Testing::MemoryDeviceAuthorizationService, { users: nil, clients: nil }, :interval]
    ]
    cases.each do |type, options, key|
      error = assert_raises(ArgumentError) { type.new(**options, key => 10) }

      assert_includes error.message, "#{key}_seconds:"
    end
  end
end
