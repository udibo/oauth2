# frozen_string_literal: true

require_relative "test_helper"
require_relative "../codemods/seconds"

class SecondsMigrationTest < Minitest::Test
  def test_mixed_keywords_are_left_for_review
    ["timeout_seconds: 5", '"timeout_seconds": 5', "**settings"].each do |other|
      source = "Udibo::OAuth2::DirectClient.new(timeout: 0, #{other})"
      assert_output("", /Review/) { assert_equal source, SecondsMigration.new.migrate(source) }
    end
  end

  def test_only_changes_known_constructor_keywords
    source = <<~SOURCE
      # café
      timeout = 5
      Udibo::OAuth2::DirectClient.new(timeout:, client_id: "client")
      ::Udibo::OAuth2::TokenPolicy.new(access_token_lifetime: 900)
      Other.new(timeout: 8)
      client.call(timeout: 2)
      "Udibo::OAuth2::DirectClient.new(timeout: 1)"
    SOURCE
    expected = source.sub("timeout:,", "timeout_seconds: timeout,").sub("lifetime:", "lifetime_seconds:")
    migration = SecondsMigration.new

    assert_equal expected, migration.migrate(source)
    assert_equal expected, migration.migrate(expected)
  end
end
