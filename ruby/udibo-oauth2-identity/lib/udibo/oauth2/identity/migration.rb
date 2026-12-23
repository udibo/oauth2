# frozen_string_literal: true

module Udibo
  module OAuth2
    module Identity
      # The verifier was at capacity. Do not count this as an incorrect password.
      class PasswordNotChecked < StandardError
      end

      # Verify bounded work factors on imported credentials.
      class LegacyVerifier
        BCRYPT = %r{\A\$2[aby]\$(0[4-9]|1[0-4])\$[./A-Za-z0-9]{53}\z}
        private_constant :BCRYPT

        # Enable one import format. bcrypt and argon2 are optional integrations.
        # @example
        #   Udibo::OAuth2::Identity::LegacyVerifier.new(:pbkdf2)
        def initialize(format, max_concurrent: 4)
          unless %i[pbkdf2 bcrypt argon2
                    scrypt].include?(format) && max_concurrent.is_a?(Integer) && max_concurrent.positive?
            raise ArgumentError, "invalid import verifier"
          end

          require format.to_s if %i[bcrypt argon2].include?(format)
          @format = format
          @slots = SizedQueue.new(max_concurrent)
        rescue LoadError
          raise ArgumentError, "install the #{format} gem for this import format"
        end

        # Pick the first verifier that recognizes the storage format, before checking the password.
        # @example
        #   verifier = Udibo::OAuth2::Identity::LegacyVerifier.new(:pbkdf2)
        #   Udibo::OAuth2::Identity::LegacyVerifier.find({"import" => verifier}, Udibo::OAuth2::Secret.new("unknown"))
        def self.find(verifiers, stored)
          verifiers.find do |_, verifier|
            verifier.recognizes?(stored) == true
          rescue StandardError
            false
          end
        end

        # Check a stored format without performing a password derivation.
        # @example
        #   verifier = Udibo::OAuth2::Identity::LegacyVerifier.new(:pbkdf2)
        #   verifier.recognizes?(Udibo::OAuth2::Secret.new("unknown"))
        def recognizes?(stored)
          text = stored.expose
          return false if text.bytesize > 2048

          case @format
          when :bcrypt then BCRYPT.match?(text)
          when :argon2 then text.start_with?("$argon2id$", "$argon2i$", "$argon2d$")
          when :scrypt then text.start_with?("$scrypt$")
          else
            pbkdf2_parameters(text)
            true
          end
        rescue ArgumentError, KeyError
          false
        end

        # Parse a PHC record into string-keyed parameters and binary salt and hash fields.
        # @example
        #   Udibo::OAuth2::Identity::LegacyVerifier.parse_phc("$pbkdf2-sha256$i=600000$c2FsdA$aGFzaA")
        def self.parse_phc(text)
          return unless text.ascii_only? && text.bytesize <= 2048

          prefix, id, *parts = text.split("$", -1)
          return unless prefix == "" && /\A[a-z0-9-]{1,32}\z/.match?(id.to_s)

          version = parts.shift.to_s.delete_prefix("v=").to_i if /\Av=\d{1,10}\z/.match?(parts.first)
          # @type var params: Hash[String, String]
          params = {}
          if parts.first&.include?("=")
            parts.shift.to_s.split(",", -1).each do |part|
              key, _, value = part.partition("=")
              return nil if params.key?(key) || !/\A[a-z0-9-]+\z/.match?(key) || !%r{\A[a-zA-Z0-9./+-]+\z}.match?(value)

              params[key] = value
            end
          end
          return if parts.size > 2 || parts.any?(&:empty?)

          salt, hash = parts.map { |part| decode(part) }
          { "id" => id, "version" => version, "params" => params, "salt" => salt, "hash" => hash }.compact
        rescue ArgumentError
          nil
        end

        def self.decode(text)
          raise ArgumentError unless %r{\A[a-zA-Z0-9+/]+\z}.match?(text)

          (text + ("=" * (-text.size % 4))).unpack1("m0").to_s
        end
        private_class_method :decode

        # Check the legacy format's byte-level result. A sign-in also rejects empty passwords.
        # @example
        #   verifier = Udibo::OAuth2::Identity::LegacyVerifier.new(:pbkdf2)
        #   verifier.matches?(Udibo::OAuth2::Secret.new("sample"), Udibo::OAuth2::Secret.new("unknown"))
        def matches?(password, stored)
          text = stored.expose
          return false if text.bytesize > 2048

          begin
            @slots.push(true, true)
          rescue ThreadError
            raise PasswordNotChecked, "legacy verification at capacity"
          end
          begin
            case @format
            when :bcrypt then bcrypt?(password.expose, text)
            when :argon2 then argon(password.expose, text)
            when :scrypt then scrypt(password.expose, text)
            else pbkdf2(password.expose, text)
            end
          rescue ArgumentError, KeyError, OpenSSL::OpenSSLError
            false
          ensure
            @slots.pop
          end
        end

        private

        def bcrypt?(password, text)
          return false unless BCRYPT.match?(text)

          BCrypt::Password.new(text).is_password?(password.b.byteslice(0, 72).to_s)
        end

        def record(text)
          value = self.class.parse_phc(text)
          raise ArgumentError unless value && value.fetch("salt").bytesize.between?(1, 1024) &&
                                     value.fetch("hash").bytesize.between?(16, 64)

          value
        end

        def argon(password, text)
          data = record(text)
          return false unless %w[argon2id argon2i
                                 argon2d].include?(data["id"]) && [16, 19].include?(data.fetch("version", 16))

          params = data.fetch("params")
          return false unless params.keys.sort == %w[m p t] && data.fetch("salt").bytesize >= 8
          return false unless params.values.all? { |value| /\A[1-9]\d{0,8}\z/.match?(value) }

          memory, passes, lanes = params.values_at("m", "t", "p").map(&:to_i)
          return false unless memory.between?(8 * lanes, 262_144) && passes <= 10 && lanes <= 16

          encoded = data["version"] ? text : text.sub("$m=", "$v=16$m=")
          Argon2::Password.verify_password(password, encoded)
        end

        def scrypt(password, text)
          data = record(text)
          params = data.fetch("params")
          return false unless data["id"] == "scrypt" && params.keys.sort == %w[ln p r]
          return false unless params.values.all? { |value| /\A[1-9]\d{0,8}\z/.match?(value) }

          log, block, lanes = params.values_at("ln", "r", "p").map(&:to_i)
          return false if log > 20 || lanes > 4 || 128 * block * (1 << log) > 256 * 1024 * 1024

          expected = data.fetch("hash")
          actual = OpenSSL::KDF.scrypt(password, salt: data.fetch("salt"), N: 1 << log, r: block, p: lanes,
                                                 length: expected.bytesize)
          OpenSSL.fixed_length_secure_compare(expected, actual)
        end

        def pbkdf2_parameters(text)
          digest, rounds, salt, expected = parse_pbkdf2(text)
          raise ArgumentError unless expected.bytesize.between?(16, 64) && salt.bytesize.between?(1, 1024)

          block_size = { "sha1" => 20, "sha256" => 32, "sha512" => 64 }.fetch(digest)
          cost = rounds * expected.bytesize.fdiv(block_size).ceil * (digest == "sha512" ? 2 : 1)
          raise ArgumentError unless cost.between?(1, 2_000_000)

          [digest, rounds, salt, expected]
        end

        def pbkdf2(password, text)
          digest, rounds, salt, expected = pbkdf2_parameters(text)

          actual = OpenSSL::KDF.pbkdf2_hmac(password, salt: salt, iterations: rounds, length: expected.bytesize,
                                                      hash: digest)
          OpenSSL.fixed_length_secure_compare(expected, actual)
        end

        def parse_pbkdf2(text)
          django = /\Apbkdf2_(sha1|sha256|sha512)\$([1-9]\d{0,9})\$([^$]+)\$([^$]+)\z/.match(text)
          return [django[1], django[2].to_i, django[3], django[4].to_s.unpack1("m0").to_s] if django

          passlib =
            %r{\A\$pbkdf2(?:-(sha1|sha256|sha512))?\$([1-9]\d{0,9})\$([a-zA-Z0-9./]+)\$([a-zA-Z0-9./]+)\z}.match(text)
          if passlib
            values = [passlib[3], passlib[4]].map { |v| self.class.send(:decode, v.to_s.tr(".", "+")) }
            return [passlib[1] || "sha1", passlib[2].to_i, values.fetch(0), values.fetch(1)]
          end
          data = record(text)
          raise ArgumentError unless data.fetch("id").start_with?("pbkdf2-") && data.fetch("params").keys == ["i"]

          iterations = data.fetch("params").fetch("i")
          raise ArgumentError unless /\A[1-9]\d{0,9}\z/.match?(iterations)

          [data.fetch("id").delete_prefix("pbkdf2-"), iterations.to_i, data.fetch("salt"), data.fetch("hash")]
        end
      end
    end
  end
end
