# frozen_string_literal: true

require_relative "test_helper"

class JsonAdapterTest < Minitest::Test
  def test_default_json_object_writer
    members = Udibo::OAuth2.const_get(:UniqueMembers)

    assert_raises(JSON::ParserError) do
      JSON.parse('{"a":[{"name":1,"na\\u006de":2}]}', object_class: members, freeze: true)
    end
  end
end
