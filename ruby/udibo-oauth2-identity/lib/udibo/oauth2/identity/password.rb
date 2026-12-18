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

        # Rehydrate a stored credential.
        # @example
        #   Udibo::OAuth2::Identity::PasswordCredential.new(salt: "salt", digest: Udibo::OAuth2::Secret.new("x" * 32))
        def initialize(salt:, digest:, iterations: nil)
          raise ArgumentError, "invalid password digest" unless digest.expose.bytesize == 32 && !salt.empty?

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
            digest.matches?(other.digest.expose)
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
          raise ArgumentError, "invalid work factor" unless iterations.is_a?(Integer) && iterations.positive?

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
    end
  end
end
