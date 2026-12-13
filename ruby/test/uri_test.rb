# frozen_string_literal: true

require_relative "test_helper"
require "uri"

class UriTest < Minitest::Test
  Address = Udibo::OAuth2::NetworkAddress
  Resource = Udibo::OAuth2::ResourceIndicator

  def test_addresses
    JSON.parse(File.read("../conformance/vectors/private-address.json")).fetch("cases").each do |row|
      name = row.fetch("name")
      ip = Address.literal(URI.parse(row.fetch("url")).hostname)

      assert_equal IPAddr.new(row.fetch("address")), ip, name
      assert_equal row.fetch("public"), Address.public?(ip), name
    end
  end

  def test_resources
    JSON.parse(File.read("../conformance/vectors/resource-indicator.json")).fetch("cases").each do |row|
      value = row.fetch("value")
      if row.fetch("valid")
        assert_equal value, Resource.read([value]), row.fetch("name")
      else
        error = assert_raises(Udibo::OAuth2::Error, row.fetch("name")) { Resource.read([value]) }

        assert_equal "invalid_target", error.code
      end
    end
  end

  def test_redirects
    JSON.parse(File.read("../conformance/vectors/redirect-uri.json")).fetch("cases").each do |row|
      suffix = Udibo::OAuth2::PublicSuffix.method(:public_suffix?) if row.fetch("public_suffix_list")
      actual = Udibo::OAuth2::RedirectUri.match(row.fetch("registered"), row.fetch("redirect_uri"), public_suffix: suffix)
      expected = row.fetch("match")
      if expected
        assert_equal expected, actual, row.fetch("name")
      else
        assert_nil actual, row.fetch("name")
      end
    end
  end
end
