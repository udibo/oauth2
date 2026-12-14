# frozen_string_literal: true

module Udibo
  module OAuth2
    # An AES-256-GCM key for one purpose, derived with HKDF-SHA-256.
    class Sealer
      # Supply a high-entropy master secret and a distinct label per purpose.
      # @example
      #   Udibo::OAuth2::Sealer.new(secret: Udibo::OAuth2::Secret.new("x" * 32), info: "example")
      def initialize(secret:, info:, random: OpenSSL::Random)
        raise ArgumentError, "empty sealing secret" if secret.expose.empty?

        @random = random
        @key = Secret.new(OpenSSL::KDF.hkdf(secret.expose, salt: "", info: info, length: 32, hash: "SHA256"))
      end

      # Encrypt bytes with a fresh 96-bit IV. Return a wrapped credential.
      # @example
      #   key = Udibo::OAuth2::Secret.new("x" * 32)
      #   Udibo::OAuth2::Sealer.new(secret: key, info: "example").seal("data")
      def seal(plaintext)
        cipher = OpenSSL::Cipher.new("aes-256-gcm").encrypt
        iv = @random.random_bytes(12)
        cipher.key = @key.expose
        cipher.iv = iv
        cipher.auth_data = ""
        data = plaintext.empty? ? "".b : cipher.update(plaintext)
        Secret.new(Crypto.base64url(iv + data + cipher.final + cipher.auth_tag(16)))
      end

      # Seal JSON-ready values. Convert wrapped credentials explicitly at the storage boundary.
      # @example
      #   sealer = Udibo::OAuth2::Sealer.new(secret: Udibo::OAuth2::Crypto.random_token, info: "example")
      #   sealer.seal_json({"sub" => "user"})
      def seal_json(value)
        seal(JSON.generate(value, max_nesting: 64))
      end

      # Return the authenticated JSON value or nil on authentication or decoding failure.
      # @example
      #   sealer = Udibo::OAuth2::Sealer.new(secret: Udibo::OAuth2::Crypto.random_token, info: "example")
      #   sealer.open_json(sealer.seal_json({"sub" => "user"}))
      def open_json(sealed)
        bytes = self.open(sealed)
        return unless bytes

        text = bytes.force_encoding("UTF-8")
        return unless text.valid_encoding?

        JSON.parse(text, object_class: UniqueMembers, allow_duplicate_key: false, max_nesting: 64)
      rescue JSON::ParserError, ArgumentError
        nil
      end

      # Return authenticated bytes or nil for a malformed or untrusted value.
      # @example
      #   key = Udibo::OAuth2::Secret.new("x" * 32)
      #   sealer = Udibo::OAuth2::Sealer.new(secret: key, info: "example")
      #   sealer.open(sealer.seal("data"))
      def open(sealed)
        raw = Crypto.decode(sealed.expose)
        return if raw.bytesize < 28

        cipher = OpenSSL::Cipher.new("aes-256-gcm").decrypt
        cipher.key = @key.expose
        cipher.iv = raw.byteslice(0, 12).to_s
        cipher.auth_tag = raw.byteslice(-16, 16).to_s
        cipher.auth_data = ""
        data = raw.bytesize == 28 ? "".b : cipher.update(raw.byteslice(12, raw.bytesize - 28).to_s)
        data + cipher.final
      rescue ArgumentError, OpenSSL::Cipher::CipherError
        nil
      end
    end
  end
end
