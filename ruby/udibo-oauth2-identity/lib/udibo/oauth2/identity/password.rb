# frozen_string_literal: true

module Udibo
  module OAuth2
    module Identity
      # A native salted password hash. The digest is a Secret even in storage adapters.
      class PasswordCredential
        # Per-password random salt.
        # @example
        #   Udibo::OAuth2::Identity::PasswordHasher.new.create(Udibo::OAuth2::Secret.new("example")).salt
        attr_reader :salt

        # Derived password bytes.
        # @example
        #   Udibo::OAuth2::Identity::PasswordHasher.new.create(Udibo::OAuth2::Secret.new("example")).digest
        attr_reader :digest

        # PBKDF2 iteration count, absent on pre-parameter credentials.
        # @example
        #   Udibo::OAuth2::Identity::PasswordHasher.new.create(Udibo::OAuth2::Secret.new("example")).iterations
        attr_reader :iterations

        # Stored algorithm. Older rows use PBKDF2.
        # @example
        #   Udibo::OAuth2::Identity::PasswordHasher.new.create(Udibo::OAuth2::Secret.new("example")).algorithm
        attr_reader :algorithm

        # Algorithm-specific settings for exact conditional writes.
        # @example
        #   Udibo::OAuth2::Identity::PasswordHasher.new.create(Udibo::OAuth2::Secret.new("example")).settings
        attr_reader :settings

        # Rehydrate a stored credential.
        # @example
        #   Udibo::OAuth2::Identity::PasswordCredential.new(salt: "salt", digest: Udibo::OAuth2::Secret.new("x" * 32))
        def initialize(salt:, digest:, iterations: nil, algorithm: "pbkdf2-sha256", settings: nil)
          raise ArgumentError, "invalid password digest" unless digest.expose.bytesize == 32 && !salt.empty?

          @algorithm = algorithm.dup.freeze
          @settings = settings&.dup&.freeze
          @salt = salt.dup.freeze
          @digest = digest
          @iterations = iterations
          freeze
        end

        # Compare complete credential values for conditional store writes.
        # @example
        #   credential = Udibo::OAuth2::Identity::PasswordHasher.new.create(Udibo::OAuth2::Secret.new("example"))
        #   credential == credential
        def ==(other)
          other.is_a?(PasswordCredential) && salt == other.salt && iterations == other.iterations &&
            algorithm == other.algorithm && settings == other.settings && digest.matches?(other.digest.expose)
        end
      end

      # Native PBKDF2-HMAC-SHA-256 hashing with per-password parameters.
      class PasswordHasher
        EQUALIZATION_SALT = "00000000000000000000000000000000"
        private_constant :EQUALIZATION_SALT

        # Set the work factor for new credentials.
        # @example
        #   Udibo::OAuth2::Identity::PasswordHasher.new
        def initialize(iterations: DEFAULT_PBKDF2_ITERATIONS)
          raise ArgumentError, "invalid work factor" unless iterations.is_a?(Integer) && iterations.between?(1,
                                                                                                             2_147_483_647)

          @iterations = iterations
        end

        # Derive 32 bytes using the salt as written.
        # @example
        #   Udibo::OAuth2::Identity::PasswordHasher.new.derive(Udibo::OAuth2::Secret.new("sample"), salt: "example")
        def derive(password, salt:, iterations: @iterations)
          Secret.new(OpenSSL::KDF.pbkdf2_hmac(password.expose, salt: salt, iterations: iterations, length: 32,
                                                               hash: "SHA256"))
        end

        # Store a fresh random salt with the hash and spend the verification work budget.
        # @example
        #   Udibo::OAuth2::Identity::PasswordHasher.new.create(Udibo::OAuth2::Secret.new("sample"))
        def create(password)
          raise ArgumentError, "empty password" if password.expose.empty?

          salt = Identity.generate_salt
          digest = derive(password, salt: salt)
          spend_remaining_work(password, @iterations)
          PasswordCredential.new(salt: salt, iterations: @iterations, digest: digest)
        end

        # Authenticate against the saved work factor, then fill to the current work budget.
        # @example
        #   h = Udibo::OAuth2::Identity::PasswordHasher.new
        #   password = Udibo::OAuth2::Secret.new("sample")
        #   h.verify?(password, h.create(password))
        def verify?(password, credential)
          return false if password.expose.empty?

          iterations = credential.iterations || LEGACY_PBKDF2_ITERATIONS
          unless credential.algorithm == "pbkdf2-sha256" && credential.settings.nil? &&
                 iterations.is_a?(Integer) && iterations.between?(1, [@iterations, 10_000_000].max)
            spend_remaining_work(password, 0)
            return false
          end
          verified = credential.digest.matches?(derive(password, salt: credential.salt, iterations: iterations).expose)
          spend_remaining_work(password, iterations)
          verified
        end

        # Decide whether a successful sign-in should update a credential.
        # @example
        #   h = Udibo::OAuth2::Identity::PasswordHasher.new
        #   h.needs_rehash?(h.create(Udibo::OAuth2::Secret.new("sample")))
        def needs_rehash?(credential)
          iterations = credential.iterations
          iterations.nil? || iterations < @iterations
        end

        private

        def spend_remaining_work(password, completed_iterations)
          remaining_iterations = if completed_iterations <= 0
                                   @iterations
                                 elsif completed_iterations > @iterations
                                   0
                                 else
                                   @iterations - completed_iterations + 1
                                 end
          derive(password, salt: EQUALIZATION_SALT, iterations: remaining_iterations) if remaining_iterations.positive?
        end
      end

      # Native Argon2id. Reuse one instance across threads to serialize memory use.
      class Argon2idPasswordHasher < PasswordHasher
        SETTINGS = "v=19,m=32768,p=1"
        PROFILES = { SETTINGS => 32_768, "v=19,m=19456,p=1" => 19_456, "v=19,m=65536,p=1" => 65_536 }.freeze
        private_constant :SETTINGS, :PROFILES

        # Load the optional argon2 gem.
        # @example
        #   Udibo::OAuth2::Identity::Argon2idPasswordHasher.new
        def initialize
          super
          require "argon2"
          @slot = Mutex.new
        end

        # Generate 16 salt bytes for a 32 MiB, two-pass credential.
        # @example
        #   hasher = Udibo::OAuth2::Identity::Argon2idPasswordHasher.new
        #   password = Udibo::OAuth2::Secret.new("example")
        #   hasher.create(password)
        def create(password)
          raise ArgumentError, "empty password" if password.expose.empty?

          salt = SecureRandom.random_bytes(16)
          hex = @slot.synchronize { Argon2::Engine.hash_argon2id(password.expose.b, salt, 2, 15, 1, 32) }
          PasswordCredential.new(salt: salt.unpack1("H*").to_s, digest: Secret.new([hex].pack("H*")),
                                 algorithm: "argon2id", settings: SETTINGS, iterations: 2)
        end

        # Verify one of the supported v19 profiles.
        # @example
        #   hasher = Udibo::OAuth2::Identity::Argon2idPasswordHasher.new
        #   password = Udibo::OAuth2::Secret.new("example")
        #   hasher.verify?(password, hasher.create(password))
        def verify?(password, credential)
          return false if password.expose.empty?

          memory = PROFILES[credential.settings.to_s]
          unless memory && credential.algorithm == "argon2id" && credential.iterations == 2 &&
                 credential.salt.match?(/\A[a-f0-9]{32}\z/)
            create(password)
            return false
          end
          @slot.synchronize { Argon2::Password.verify_password(password.expose.b, encoded(credential, memory)) }
        end

        # Raise smaller memory profiles after verification.
        # @example
        #   hasher = Udibo::OAuth2::Identity::Argon2idPasswordHasher.new
        #   password = Udibo::OAuth2::Secret.new("example")
        #   hasher.needs_rehash?(hasher.create(password))
        def needs_rehash?(credential)
          credential.settings == "v=19,m=19456,p=1"
        end

        private

        def encoded(credential, memory)
          salt = [[credential.salt].pack("H*")].pack("m0").delete("=")
          digest = [credential.digest.expose].pack("m0").delete("=")
          "$argon2id$v=19$m=#{memory},t=2,p=1$#{salt}$#{digest}"
        end
      end

      # Read both formats. Preserve existing Argon2id hashes after rolling back writes.
      class MixedPasswordHasher < PasswordHasher
        # Request either Argon2id writes or deliberate migration back to PBKDF2.
        # @example
        #   Udibo::OAuth2::Identity::MixedPasswordHasher.new(write_argon2id: true)
        def initialize(write_argon2id: false, migrate_from_argon2id: false, iterations: DEFAULT_PBKDF2_ITERATIONS)
          super(iterations: iterations)
          unless [true, false].include?(write_argon2id) && [true, false].include?(migrate_from_argon2id)
            raise ArgumentError, "migration options must be boolean"
          end
          raise ArgumentError, "conflicting migration directions" if write_argon2id && migrate_from_argon2id

          raise ArgumentError, "mixed budget exceeds 10,000,000 iterations" if iterations > 10_000_000

          @pb = PasswordHasher.new(iterations: iterations)
          @write = write_argon2id
          @reverse = migrate_from_argon2id
          @argon = Argon2idPasswordHasher.new
        end

        # Write only the configured format.
        # @example
        #   hasher = Udibo::OAuth2::Identity::MixedPasswordHasher.new
        #   password = Udibo::OAuth2::Secret.new("example")
        #   hasher.create(password)
        def create(password)
          pb = @pb.create(password)
          check_profile?(password, nil, 19_456)
          argon = @argon.create(password)
          check_profile?(password, nil, 65_536)
          @write ? argon : pb
        end

        # Spend the same work on every native profile and dummy sign-in.
        # @example
        #   hasher = Udibo::OAuth2::Identity::MixedPasswordHasher.new
        #   password = Udibo::OAuth2::Secret.new("example")
        #   hasher.verify?(password, hasher.create(password))
        def verify?(password, credential)
          return false if password.expose.empty?

          cost = credential.iterations || LEGACY_PBKDF2_ITERATIONS
          if credential.algorithm == "pbkdf2-sha256" && credential.settings.nil? &&
             cost.is_a?(Integer) && cost.between?(1, @iterations)
            pb = @pb.verify?(password, credential)
          else
            @pb.create(password)
            pb = false
          end
          checks = [19_456, 32_768, 65_536].map { |memory| check_profile?(password, credential, memory) }
          pb || checks.any?
        end

        # Check the migration direction after successful verification.
        # @example
        #   hasher = Udibo::OAuth2::Identity::MixedPasswordHasher.new
        #   password = Udibo::OAuth2::Secret.new("example")
        #   hasher.needs_rehash?(hasher.create(password))
        def needs_rehash?(credential)
          return @reverse || (@write && @argon.needs_rehash?(credential)) if credential.algorithm == "argon2id"

          credential.algorithm == "pbkdf2-sha256" && (@write || super)
        end

        private

        def check_profile?(password, row, memory)
          settings = "v=19,m=#{memory},p=1"
          if row && row.algorithm == "argon2id" && row.iterations == 2 &&
             row.settings == settings && row.salt.match?(/\A[a-f0-9]{32}\z/)
            return @argon.verify?(password, row)
          end

          dummy = PasswordCredential.new(salt: "0" * 32, digest: Secret.new("0" * 32),
                                         algorithm: "argon2id", settings: settings, iterations: 2)
          @argon.verify?(password, dummy)
          false
        end
      end
    end
  end
end
