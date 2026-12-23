# frozen_string_literal: true

module Udibo
  module OAuth2
    # Sign with one current key per algorithm. Publish retired keys for verification only.
    class RotatingSigningKeyProvider
      # Current signing algorithms, default first.
      # @example
      #   key = Udibo::OAuth2::SigningKey.generate
      #   Udibo::OAuth2::RotatingSigningKeyProvider.new(current: [key]).signing_algorithms
      attr_reader :signing_algorithms

      # Build an immutable deployment snapshot. Keep previous public keys through the last token's expiry.
      # @example
      #   old = Udibo::OAuth2::SigningKey.generate
      #   fresh = Udibo::OAuth2::SigningKey.generate
      #   Udibo::OAuth2::RotatingSigningKeyProvider.new(current: [fresh], previous: [old])
      def initialize(current:, previous: [])
        unless current.is_a?(Array) && previous.is_a?(Array) && current.any? && (current + previous).all?(SigningKey)
          raise ArgumentError, "expected current and previous signing keys"
        end

        @current = current.to_h { |key| [key.public_jwk.fetch("alg"), key] }.freeze
        raise ArgumentError, "duplicate current signing algorithm" unless @current.size == current.size

        @signing_algorithms = @current.keys.freeze
        published = current.to_h { |key| [key.public_jwk.fetch("kid"), key.public_jwk] }
        raise ArgumentError, "duplicate current key ID" unless published.size == current.size

        previous.each do |key|
          kid = key.public_jwk.fetch("kid")
          raise ArgumentError, "conflicting key ID" if published.key?(kid) && published[kid] != key.public_jwk

          published[kid] = key.public_jwk
        end
        @jwks = { "keys" => published.values.freeze }.freeze
        freeze
      end

      # Import a keygen JWK, an array of current keys or a rotate key set from a private store.
      # @example
      #   key = Udibo::OAuth2::SigningKey.generate
      #   Udibo::OAuth2::RotatingSigningKeyProvider.load(key.private_jwk)
      def self.load(secret)
        data = JSON.parse(secret.expose, object_class: UniqueMembers, allow_duplicate_key: false, max_nesting: 16)
        if data.is_a?(Hash) && data.key?("current")
          current = data.fetch("current")
          previous = data.fetch("previous", [])
        else
          current = data
          # @type var previous: Array[untyped]
          previous = []
        end
        current = [current] if current.is_a?(Hash)
        unless current.is_a?(Array) && previous.is_a?(Array) && (current + previous).all?(Hash)
          raise ArgumentError, "invalid key set"
        end

        new(current: current.map { |row| SigningKey.new(Secret.new(JSON.generate(row))) },
            previous: previous.map { |row| SigningKey.new(Secret.new(JSON.generate(row))) })
      rescue JSON::ParserError, JSON::GeneratorError
        raise ArgumentError, "invalid key set", cause: nil
      end

      # Return the default or requested current key, raising KeyError if absent.
      # @example
      #   key = Udibo::OAuth2::SigningKey.generate
      #   Udibo::OAuth2::RotatingSigningKeyProvider.new(current: [key]).signing_key("ES256")
      def signing_key(algorithm = nil)
        @current.fetch(algorithm || signing_algorithms.fetch(0))
      end

      # Return immutable public keys for JWKS discovery, including previous keys.
      # @example
      #   key = Udibo::OAuth2::SigningKey.generate
      #   Udibo::OAuth2::RotatingSigningKeyProvider.new(current: [key]).public_jwks
      def public_jwks
        @jwks
      end
    end

    # Publish just the active keys, without a rotation window.
    class StaticSigningKeyProvider < RotatingSigningKeyProvider
      # Supply the default key first.
      # @example
      #   Udibo::OAuth2::StaticSigningKeyProvider.new([Udibo::OAuth2::SigningKey.generate])
      def initialize(keys)
        super(current: keys)
      end

      private_class_method :load
    end
  end
end
