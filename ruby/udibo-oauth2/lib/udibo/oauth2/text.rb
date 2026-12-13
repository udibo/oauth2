# frozen_string_literal: true

require "uri"

module Udibo
  module OAuth2
    # Shared text and number rules for protocol parsers.
    module Text
      SPACE = /[\u0009-\u000d\u0020\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]/
      private_constant :SPACE

      # Return a trimmed identifier and its lookup kind.
      # @example
      #   Udibo::OAuth2::Text.identifier(" user@example.org ")
      def self.identifier(input)
        value = trim(input)
        kind = if value.include?("@")
                 "email"
               elsif /\A\+?(?:[0-9().-]|#{SPACE})+\z/o.match?(value) && value.count("0-9") >= 7
                 "phone"
               else
                 "username"
               end
        [value, kind]
      end

      # Apply default Unicode lowercase including word-final sigma.
      # @example
      #   Udibo::OAuth2::Text.email_fold("A@example.org")
      def self.email_fold(input)
        text = trim(input)
        return text.downcase unless text.include?("Σ")

        chars = text.chars
        preceding = false
        chars.each_with_index do |char, index|
          next if /\p{Case_Ignorable}/.match?(char)

          if char == "Σ" && preceding
            following = index + 1
            following += 1 while /\p{Case_Ignorable}/.match?(chars[following])
            chars[index] = "ς" unless /\p{Cased}/.match?(chars[following])
          end
          preceding = /\p{Cased}/.match?(char)
        end
        chars.join.downcase
      end

      # Decode a form without collapsing repeated fields.
      # @example
      #   Udibo::OAuth2::Text.form_decode("a=1&a=2")
      def self.form_decode(body)
        body.b.split("&").filter_map do |part|
          next if part.empty?

          key, _, value = part.partition("=")
          [URI.decode_www_form_component(key.gsub(/%(?![a-f0-9]{2})/i, "%25")).scrub,
           URI.decode_www_form_component(value.gsub(/%(?![a-f0-9]{2})/i, "%25")).scrub]
        end
      end

      # Return a safe unsigned integer or nil for malformed or excessive input.
      # @example
      #   Udibo::OAuth2::Text.non_negative_integer("60")
      def self.non_negative_integer(text)
        return unless /\A[0-9]+\z/.match?(text)

        digits = text.sub(/\A0+/, "")
        return if digits.size > 16

        number = digits.to_i
        number if number < 2**53
      end

      def self.trim(text)
        text.sub(/\A#{SPACE}+/o, "").reverse.sub(/\A#{SPACE}+/o, "").reverse
      end
      private_class_method :trim
    end
  end
end
