# frozen_string_literal: true

require_relative "test_helper"
require "open3"

class SecretOutputTest < Minitest::Test
  def test_lint_implicit_serialization_and_logging
    source = <<~'RUBY'
      def write(token)
        value = Secret.new("test")
        data = { "token" => [value] }
        JSON.generate(data)
        URI.encode_www_form(access_token: token.access_token)
        log.info(value.expose)
        puts "secret=#{value}"
        value.to_s
        JSON.generate(token: value.expose)
      end
    RUBY
    output, errors, status = Open3.capture3("bundle", "exec", "rubocop", "--only", "Udibo/SecretOutput",
                                            "--stdin", "udibo-oauth2/lib/probe.rb", "-f", "json", stdin_data: source)

    assert_empty errors
    assert_equal 1, status.exitstatus
    offenses = JSON.parse(output).fetch("files").first.fetch("offenses")

    assert_equal([4, 5, 6, 7, 8], offenses.map { |item| item.dig("location", "line") })
  end
end
