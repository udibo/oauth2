# frozen_string_literal: true

module Udibo
  module OAuth2
    module Identity
      # RFC 6238 authenticator codes. Supply a base32 Secret and an explicit time.
      class Totp
        ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        private_constant :ALPHABET

        # Select the parameters shared with the user's authenticator.
        # @example
        #   Udibo::OAuth2::Identity::Totp.new(algorithm: "SHA-256")
        def initialize(algorithm: "SHA-1", digits: 6, period_seconds: 30)
          raise ArgumentError, "invalid algorithm" unless %w[SHA-1 SHA-256 SHA-512].include?(algorithm)
          raise ArgumentError, "invalid digits" unless digits.is_a?(Integer) && digits.between?(1, 10)
          raise ArgumentError, "invalid period" unless period_seconds.is_a?(Integer) && period_seconds.positive?

          @algorithm = algorithm.delete("-").freeze
          @digits = digits
          @period = period_seconds
        end

        # Encode binary key material without padding.
        # @example
        #   Udibo::OAuth2::Identity::Totp.encode(Udibo::OAuth2::Secret.new("example"))
        def self.encode(bytes)
          bits = bytes.expose.unpack1("B*").to_s
          Secret.new(bits.scan(/.{1,5}/).map { |v| ALPHABET[v.to_s.ljust(5, "0").to_i(2)] }.join)
        end

        # Decode a base32 authenticator key.
        # @example
        #   Udibo::OAuth2::Identity::Totp.decode(Udibo::OAuth2::Secret.new("JBSWY3DP"))
        def self.decode(secret)
          text = secret.expose.gsub(/[[:space:]]/, "").upcase.sub(/=+\z/, "")
          unless /\A[A-Z2-7]+\z/.match?(text) && [0, 2, 4, 5, 7].include?(text.size % 8)
            raise ArgumentError, "invalid base32"
          end

          bits = text.each_char.map { |ch| format("%05b", ALPHABET.index(ch)) }.join
          Secret.new([bits[0, bits.size / 8 * 8]].pack("B*"))
        end

        # Generate a 160-bit enrolled secret.
        # @example
        #   Udibo::OAuth2::Identity::Totp.generate
        def self.generate
          encode(Secret.new(SecureRandom.random_bytes(20)))
        end

        # Build an otpauth URI for an enrollment QR code.
        # @example
        #   totp = Udibo::OAuth2::Identity::Totp
        #   totp.new.provision(totp.generate, issuer: "Example", account_name: "alice")
        def provision(secret, issuer:, account_name:)
          label = [issuer, account_name].map { |part| URI.encode_uri_component(part) }.join(":")
          query = URI.encode_www_form(secret: secret.expose, issuer: issuer, algorithm: @algorithm, digits: @digits,
                                      period: @period)
          Secret.new("otpauth://totp/#{label}?#{query}")
        end

        # Produce the code for a particular step.
        # @example
        #   totp = Udibo::OAuth2::Identity::Totp
        #   totp.new.code(totp.generate, at: Time.at(60))
        def code(secret, at:)
          hotp(self.class.decode(secret), at.to_i.div(@period))
        end

        # Return the matched step. Persist it atomically to reject replays.
        # @example
        #   totp = Udibo::OAuth2::Identity::Totp
        #   key = totp.generate
        #   totp.new.verify(key, totp.new.code(key, at: Time.at(60)), at: Time.at(60))
        def verify(secret, presented, at:, windows: 1)
          raise ArgumentError, "invalid window" unless windows.is_a?(Integer) && windows >= 0

          digits = presented.expose.gsub(/[[:space:]]/, "")
          return unless digits.size == @digits && /\A[0-9]+\z/.match?(digits)

          key = self.class.decode(secret)
          current = at.to_i.div(@period)
          matched = nil
          [current - windows, 0].max.upto(current + windows) do |step|
            matched = step if hotp(key, step).matches?(digits)
          end
          matched
        end

        private

        def hotp(key, step)
          digest = OpenSSL::HMAC.digest(@algorithm, key.expose, [step].pack("Q>"))
          offset = digest.getbyte(-1).to_i & 15
          value = digest.byteslice(offset, 4).to_s.unpack1("N").to_i & 0x7fff_ffff
          Secret.new((value % (10**@digits)).to_s.rjust(@digits, "0"))
        end
      end

      # One-use backup credentials. Store only their digests.
      module RecoveryCodes
        ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
        private_constant :ALPHABET

        # Generate independent codes with 80 random bits each.
        # @example
        #   Udibo::OAuth2::Identity::RecoveryCodes.generate
        def self.generate(count: 10)
          raise ArgumentError, "invalid recovery code count" unless count.is_a?(Integer) && count.positive?

          Array.new(count) do
            chars = Array.new(RECOVERY_CODE_LENGTH) { ALPHABET[SecureRandom.random_number(32)] }.join
            Secret.new(chars.insert(8, "-"))
          end.freeze
        end

        # Normalize an entered backup credential for hashing.
        # @example
        #   Udibo::OAuth2::Identity::RecoveryCodes.normalize(Udibo::OAuth2::Secret.new("abcd-1234"))
        def self.normalize(code)
          Secret.new(code.expose.upcase.gsub(/[^0-9A-Z]/, ""))
        end

        # Compute the digest saved at enrollment.
        # @example
        #   codes = Udibo::OAuth2::Identity::RecoveryCodes
        #   codes.digest(codes.generate.fetch(0))
        def self.digest(code)
          Secret.new(OpenSSL::Digest::SHA256.hexdigest(normalize(code).expose))
        end

        # Find the matched index without stopping early.
        # @example
        #   codes = Udibo::OAuth2::Identity::RecoveryCodes
        #   code = codes.generate.fetch(0)
        #   codes.verify(code, [codes.digest(code)])
        def self.verify(code, digests)
          return unless normalize(code).expose.length == RECOVERY_CODE_LENGTH

          actual = digest(code)
          index = nil
          digests.each_with_index { |expected, i| index = i if expected.matches?(actual.expose) }
          index
        end
      end
    end
  end
end
