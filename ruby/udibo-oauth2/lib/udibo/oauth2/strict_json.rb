# frozen_string_literal: true

require "json"

module Udibo
  module OAuth2
    # JSON 2.9 on Ruby 3.4 ignores allow_duplicate_key. The parser calls
    # this writer on every object member, including escaped and nested keys.
    class UniqueMembers < Hash
      def []=(key, value)
        raise JSON::ParserError, "duplicate JSON member" if key?(key)

        super
      end
    end
    private_constant :UniqueMembers
  end
end
