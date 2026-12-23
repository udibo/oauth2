# frozen_string_literal: true

module Udibo
  module OAuth2
    module Identity
      # Shared event and rate-limit policy for account operations.
      module Protection
        private

        def emit(type, **fields)
          @events&.call(fields.compact.merge(type: type).freeze)
        rescue StandardError
          # An observer cannot turn a committed credential change into a retry.
          nil
        end

        def throttle(limiter, key, type, **fields)
          return unless limiter

          begin
            result = limiter.check(key)
            delay = result.fetch(:retry_after_ms)
            raise TypeError unless delay.is_a?(Integer) && delay >= 0
            return if result.fetch(:allowed) == true
            raise TypeError unless delay.positive?
          rescue Error
            raise
          rescue StandardError
            return if @log_only

            raise Error.new("rate_limited", retry_after_ms: 1000)
          end
          emit(type, **fields, retry_after_ms: delay, enforced: !@log_only)
          raise Error.new("rate_limited", retry_after_ms: delay) unless @log_only
        end
      end
      private_constant :Protection

      # Password sign-in with an application account store. The store owns unique
      # identifiers and conditional writes. Passwords remain wrapped throughout.
      class Service
        include Protection

        # Supply a per-identifier limiter and an optional account lockout.
        # @example
        #   Udibo::OAuth2::Identity::Service.new(users: Object.new)
        def initialize(users:, passwords: PasswordHasher.new, password_policy: PasswordPolicy.new,
                       lockout: nil, rate_limiter: nil, log_only: false,
                       resolver: nil, legacy_verifiers: {}, events: nil, failed_sign_in_floor_ms: 250,
                       elapsed_clock: Clock.new, sleeper: Kernel.method(:sleep))
          raise ArgumentError unless failed_sign_in_floor_ms.is_a?(Integer) && failed_sign_in_floor_ms >= 0
          raise ArgumentError unless [true, false].include?(log_only)

          @users = users
          @passwords = passwords
          @password_policy = password_policy
          @lockout = lockout
          @limiter = rate_limiter
          @log_only = log_only
          @resolver = resolver
          @verifiers = legacy_verifiers.dup.freeze
          @events = events
          @floor = failed_sign_in_floor_ms
          @elapsed_clock = elapsed_clock
          @sleeper = sleeper
        end

        # Create an account with an exact, policy-checked password. The profile reaches the
        # user store as given; from Routes it is untrusted request input.
        # @example
        #   store = Object.new
        #   def store.create(profile, credential) = Data.define(:id).new("example")
        #   service = Udibo::OAuth2::Identity::Service.new(users: store)
        #   service.sign_up(profile: {login: "sam"}, password: Udibo::OAuth2::Secret.new("a long example"))
        def sign_up(profile:, password:)
          user = @users.create(profile, new_credential(password))
          emit("sign_up", user_id: user.id)
          user
        end

        # Return a matching user or nil after an indistinguishable refusal.
        # @example
        #   store = Object.new
        #   def store.find_by_identifier(name) = nil
        #   service = Udibo::OAuth2::Identity::Service.new(users: store)
        #   service.sign_in(identifier: "sam", password: Udibo::OAuth2::Secret.new("example"))
        def sign_in(identifier:, password:)
          start = @elapsed_clock.monotonic_seconds
          name = Text.identifier(identifier).first.freeze
          throttle(@limiter, window(name), "sign_in.rate_limited", identifier: name)
          user = @users.find_by_identifier(name) unless name.empty?
          account = if user
                      user if authenticate(user.id, name, password)
                    else
                      resolve(name, password)
                    end
          unless account
            hold(start)
            return nil
          end

          reset_sign_in_throttle(name)
          @lockout&.reset(account.id)
          emit("sign_in.succeeded", user_id: account.id, identifier: name)
          account
        end

        # Clear an identifier's fixed window after trusted recovery.
        # @example
        #   Udibo::OAuth2::Identity::Service.new(users: Object.new).reset_sign_in_throttle("sam")
        def reset_sign_in_throttle(identifier)
          @limiter&.reset(window(identifier))
        end

        private

        def new_credential(password)
          check_password(password)
          @passwords.create(password)
        end

        def check_password(password)
          @password_policy.check!(password)
        end

        def window(name)
          "signin:#{Text.email_fold(name)}"
        end

        def hold(start)
          left = (@floor / 1000.0) - (@elapsed_clock.monotonic_seconds - start)
          @sleeper.call(left) if left.positive?
        end

        def dummy(password)
          padding = password.expose.empty? ? Secret.new("timing padding") : password
          @passwords.create(padding)
          nil
        end

        def locked?(user_id, name)
          return false unless @lockout&.status(user_id)&.fetch(:locked)

          emit("sign_in.locked", user_id: user_id, identifier: name, enforced: !@log_only)
          true
        end

        def resolve(name, password)
          rejection = "unknown_identifier"
          begin
            candidate = @resolver&.call(name, password) unless name.empty? || password.expose.empty?
          rescue PasswordNotChecked
            rejection = "not_checked"
          rescue StandardError
            candidate = nil
          end
          if candidate
            found = @users.find_by_identifier(name)
            credential = @users.get_credential(found.id) if found && found.id == candidate.id
            if found && credential && @passwords.verify?(password, credential) == true
              return dummy(password) if locked?(found.id, name) && !@log_only

              return found
            end
          end
          dummy(password)
          emit("sign_in.failed", identifier: name, reason: rejection)
          nil
        end

        def authenticate(user_id, name, password)
          reported = locked?(user_id, name)
          return dummy(password) if reported && !@log_only

          native = @users.get_credential(user_id)
          legacy = @users.get_legacy_credential(user_id) unless native || @verifiers.empty?
          unless native || legacy
            emit("sign_in.failed", identifier: name, user_id: user_id, reason: "no_password")
            return dummy(password)
          end

          reservation = @lockout&.reserve_attempt(user_id)
          if reservation && reservation[:locked] && !reservation[:just_locked]
            emit("sign_in.locked", user_id: user_id, identifier: name, enforced: !@log_only) unless reported
            unless @log_only
              @lockout.release_attempt(user_id)
              return dummy(password)
            end
          end
          begin
            return true if verify(user_id, password, native, legacy)
          rescue PasswordNotChecked
            emit("sign_in.failed", identifier: name, user_id: user_id, reason: "not_checked")
            @lockout&.release_attempt(user_id)
            return dummy(password)
          rescue StandardError
            announce(user_id, name, reservation)
            raise
          end
          emit("sign_in.failed", identifier: name, user_id: user_id, reason: "wrong_password")
          announce(user_id, name, reservation)
          false
        end

        def announce(user_id, name, reservation)
          return unless reservation && reservation[:just_locked]

          emit("lockout", user_id: user_id, identifier: name, enforced: !@log_only,
                          failures: reservation[:failures], locked_until_ms: reservation[:locked_until_ms])
        end

        def verify(user_id, password, native, legacy)
          return dummy(password) if password.expose.empty?

          if native
            return false unless @passwords.verify?(password, native) == true
            return true unless @passwords.needs_rehash?(native)
          else
            verifier = LegacyVerifier.find(@verifiers, legacy)
            return dummy(password) unless verifier
            return false unless matches_legacy?(verifier.last, password, legacy)
          end
          upgrade(user_id, password, native, legacy, verifier&.first)
        end

        def matches_legacy?(verifier, password, legacy)
          verifier.matches?(password, legacy) == true
        rescue PasswordNotChecked
          raise
        rescue StandardError
          false
        end

        def upgrade(user_id, password, native, legacy, verifier_id)
          begin
            replacement = @passwords.create(password)
            changed = @users.replace_credential(user_id, native, replacement, legacy: legacy)
          rescue StandardError
            # Persistence is best effort after a successful verification.
            return true
          end
          unless changed == true
            current = @users.get_credential(user_id)
            return current && @passwords.verify?(password, current) == true
          end
          if verifier_id
            begin
              @users.clear_legacy_credential(user_id)
            rescue StandardError
              # The new native credential already takes precedence.
            end
            emit("password.upgraded", user_id: user_id, verifier_id: verifier_id)
          end
          true
        end
      end
    end
  end
end
