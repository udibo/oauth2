# frozen_string_literal: true

require "json"

module Udibo
  module OAuth2
    # JSON 2.9 on Ruby 3.4 ignores allow_duplicate_key. The parser calls
    # this writer on every object member, including escaped and nested keys.
    class UniqueMembers < Hash
      def self.object(bytes)
        text = bytes.dup.force_encoding(Encoding::UTF_8)
        raise ArgumentError, "invalid UTF-8" unless text.valid_encoding?

        value = JSON.parse(text, object_class: UniqueMembers, allow_duplicate_key: false, freeze: true, max_nesting: 64)
        raise ArgumentError, "expected JSON object" unless value.is_a?(Hash)

        value
      end

      def self.header(value)
        return if value.bytesize > 65_536 || !value.ascii_only?

        parts = value.split(".", -1)
        return unless parts.size == 3

        object(Crypto.decode(parts.fetch(0)))
      rescue JSON::ParserError, ArgumentError
        nil
      end

      def []=(key, value)
        raise JSON::ParserError, "duplicate JSON member" if key?(key)

        super
      end
    end
    private_constant :UniqueMembers
  end
end
