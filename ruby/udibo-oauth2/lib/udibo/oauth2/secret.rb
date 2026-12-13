# frozen_string_literal: true

require "openssl"

module Udibo
  module OAuth2
    # A credential with explicit access. Persist only through a stored-record adapter.
    class Secret
      # Placeholder for every generic output path.
      REDACTED = "[REDACTED]"

      # Detect a generic serialization result before passing a credential to a service.
      # @example
      #   Udibo::OAuth2::Secret.placeholder?("[REDACTED]")
      def self.placeholder?(value)
        value == REDACTED
      end

      # Snapshot a credential without placing plaintext in a printable field.
      # @example
      #   Udibo::OAuth2::Secret.new("example")
      def initialize(value)
        raise ArgumentError, "invalid secret" unless value.is_a?(String) && value != REDACTED

        bytes = String.new(value).freeze
        @read = -> { bytes }.freeze
        freeze
      end

      # Access the immutable credential at a wire or storage boundary.
      # @example
      #   Udibo::OAuth2::Secret.new("example").expose.bytesize
      def expose
        @read.call
      end

      # Compare fixed-size digests. Empty credentials never authenticate.
      # @example
      #   Udibo::OAuth2::Secret.new("example").matches?("input")
      def matches?(presented)
        return false if expose.empty? || presented.empty? || presented == REDACTED

        OpenSSL.fixed_length_secure_compare(OpenSSL::Digest::SHA256.digest(expose),
                                            OpenSSL::Digest::SHA256.digest(presented))
      end

      # Redact interpolation and formatted output.
      # @example
      #   Udibo::OAuth2::Secret.new("example").to_s
      def to_s
        REDACTED
      end
      alias inspect to_s

      # Give Active Support a scalar instead of a reflection of the object.
      # @example
      #   Udibo::OAuth2::Secret.new("example").as_json
      def as_json(*)
        REDACTED
      end

      # Emit only the placeholder in generic JSON.
      # @example
      #   Udibo::OAuth2::Secret.new("example").to_json
      def to_json(*)
        JSON.generate(REDACTED)
      end

      # Keep pretty printers from walking the object's state.
      # @example
      #   require "pp"
      #   PP.pp(Udibo::OAuth2::Secret.new("example"), +"")
      def pretty_print(printer)
        printer.text(REDACTED)
      end

      # Reject implicit YAML storage.
      # @example
      #   require "yaml"
      #   begin
      #     YAML.dump(Udibo::OAuth2::Secret.new("example"))
      #   rescue TypeError
      #     nil
      #   end
      def encode_with(_coder)
        raise TypeError, "cannot serialize a secret"
      end
    end
  end
end
