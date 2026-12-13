# frozen_string_literal: true

require_relative "test_helper"

class TextTest < Minitest::Test
  Text = Udibo::OAuth2::Text
  Basic = Udibo::OAuth2::Basic

  def test_text
    data = JSON.parse(File.read("../conformance/vectors/text.json"))

    assert_equal %w[description emailFold formDecode identifiers nonNegativeInteger], data.keys.sort
    data.fetch("identifiers").each do |row|
      assert_equal row.fetch_values("value", "kind"), Text.identifier(row.fetch("input")), row.fetch("name")
    end
    data.fetch("emailFold").each do |row|
      assert_equal row.fetch("output"), Text.email_fold(row.fetch("input")), row.fetch("name")
    end
    data.fetch("formDecode").each do |row|
      assert_equal row.fetch("pairs"), Text.form_decode(row.fetch("body")), row.fetch("name")
    end
    data.fetch("nonNegativeInteger").each do |row|
      assert_equal [row.fetch("value")], [Text.non_negative_integer(row.fetch("input"))], row.fetch("name")
    end
  end

  def test_basic
    data = JSON.parse(File.read("../conformance/vectors/basic-auth.json"))
    data.fetch("parse").each do |row|
      result = Basic.parse(row.fetch("header"))
      expected = row.fetch("credentials")
      if expected
        refute_nil result, row.fetch("name")
        assert_equal expected.fetch("name"), result.first
        assert_equal result.last.expose, expected.fetch("pass"), row.fetch("name")
      else
        assert_nil result, row.fetch("name")
      end
    end
    data.fetch("encode").each do |row|
      password = Udibo::OAuth2::Secret.new(row.fetch("client_secret"))

      assert_equal Basic.encode(row.fetch("client_id"), password), row.fetch("header")
    end
  end
end
