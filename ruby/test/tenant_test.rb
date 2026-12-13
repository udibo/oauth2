# frozen_string_literal: true

require_relative "test_helper"

class TenantTest < Minitest::Test
  def test_shared_tenant
    cases = Udibo::OAuth2::Testing::Contracts.tenant(checkout: File.expand_path("../..", __dir__))

    assert cases.fetch("tenant").call
  end

  def test_checkout_error
    cases = Udibo::OAuth2::Testing::Contracts.tenant(checkout: __dir__) do |issuer|
      Udibo::OAuth2::Testing::FakeTenant.new(issuer: issuer)
    end
    assert_raises(ArgumentError) { cases.fetch("tenant").call }
  end
end
