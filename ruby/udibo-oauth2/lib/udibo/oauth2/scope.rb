# frozen_string_literal: true

module Udibo
  module OAuth2
    # A set of RFC 6749 tokens. Iteration and serialization keep first-seen order.
    class Scope
      include Enumerable

      # Parse a scope string, raising ArgumentError for malformed tokens.
      # @example
      #   Udibo::OAuth2::Scope.parse("read write")
      def self.parse(text)
        new(text.split(/ /, -1))
      end

      # Test a requirement, optionally using a policy for nonempty scopes.
      # @example
      #   Udibo::OAuth2::Scope.satisfied?(granted: nil, required: Udibo::OAuth2::Scope.new)
      def self.satisfied?(granted:, required:)
        return true if required.none?
        return false if granted.nil? || granted.none?
        return yield(granted, required) if block_given?

        required.all? { |token| granted.include?(token) }
      end

      # Construct from individual tokens. The empty set has no tokens.
      # @example
      #   Udibo::OAuth2::Scope.new(["read"])
      def initialize(tokens = [])
        @tokens = {}
        tokens.each do |token|
          raise ArgumentError, "invalid scope token" unless token.is_a?(String) && /\A[!#-\[\]-~]+\z/.match?(token)

          @tokens[token.dup.freeze] = true
        end
        @tokens.freeze
        freeze
      end

      # Yield each token once.
      # @example
      #   Udibo::OAuth2::Scope.parse("read read").each.to_a
      def each(&)
        return @tokens.each_key unless block_given?

        @tokens.each_key(&)
      end

      # Test exact membership.
      # @example
      #   Udibo::OAuth2::Scope.parse("read").include?("read")
      def include?(token)
        @tokens.key?(token)
      end

      # Return the union in encounter order.
      # @example
      #   Udibo::OAuth2::Scope.parse("read") | Udibo::OAuth2::Scope.parse("write")
      def |(other)
        Scope.new(to_a | other.to_a)
      end

      # Keep tokens present in both scopes.
      # @example
      #   Udibo::OAuth2::Scope.parse("read") & Udibo::OAuth2::Scope.new
      def &(other)
        Scope.new(to_a & other.to_a)
      end

      # Remove the other scope's tokens.
      # @example
      #   Udibo::OAuth2::Scope.parse("read") - Udibo::OAuth2::Scope.new
      def -(other)
        Scope.new(to_a - other.to_a)
      end

      # Compare sets independently of order.
      # @example
      #   Udibo::OAuth2::Scope.parse("read write") == Udibo::OAuth2::Scope.parse("write read")
      def ==(other)
        other.is_a?(Scope) && @tokens == other.tokens
      end
      alias eql? ==

      # Hash by membership.
      # @example
      #   Udibo::OAuth2::Scope.new.hash
      def hash
        @tokens.hash
      end

      # Encode with one space between tokens.
      # @example
      #   Udibo::OAuth2::Scope.parse("read write").to_s
      def to_s
        @tokens.keys.join(" ")
      end

      # Encode the scope as one JSON string.
      # @example
      #   Udibo::OAuth2::Scope.new.to_json
      def to_json(*)
        JSON.generate(to_s)
      end

      protected

      attr_reader :tokens
    end
  end
end
