# frozen_string_literal: true

module Udibo
  module OAuth2
    module Identity
      # WebAuthn ceremonies for a configured relying party. Keep the ceremony
      # handle in the initiating session. Send only the options to the browser.
      class PasskeyService
        include Protection

        # Pin origins, supported algorithms and verification policy before accepting responses.
        # Use a cryptographically secure random source. Deterministic sources are for tests only.
        # @example
        #   Udibo::OAuth2::Identity::PasskeyService.new(rp_id: "example.org", rp_name: "Example",
        #                                               origins: ["https://example.org"])
        def initialize(rp_id:, rp_name:, origins:, top_origins: [], related_origins: [], user_verification: "preferred",
                       max_passkeys_per_user: 25, challenge_ttl_ms: 300_000, algorithms: DEFAULT_PASSKEY_ALGORITHMS,
                       store: MemoryPasskeyStore.new, challenges: MemoryPasskeyChallengeStore.new,
                       clock: Clock.new, rate_limiter: nil, log_only: false, events: nil, random: SecureRandom)
          @random = random
          raise ArgumentError unless [challenge_ttl_ms, max_passkeys_per_user].all? { |n| n.is_a?(Integer) && n.positive? }
          raise ArgumentError unless %w[preferred required].include?(user_verification) && [true, false].include?(log_only)
          raise ArgumentError unless algorithms.is_a?(Array) && !algorithms.empty? && algorithms.uniq == algorithms
          raise ArgumentError unless rp_name.is_a?(String) && !rp_name.empty? && host?(rp_id)
          raise ArgumentError unless rp_id == "localhost" || !PublicSuffix.public_suffix?(rp_id)
          raise ArgumentError unless origins.is_a?(Array) && !origins.empty? && top_origins.is_a?(Array)
          raise ArgumentError unless related_origins.is_a?(Array)

          @rp = rp_id.dup.freeze
          @name = rp_name.dup.freeze
          @verification = user_verification.dup.freeze
          @limit = max_passkeys_per_user
          @ttl = challenge_ttl_ms
          @algorithms = algorithms.map do |name|
            raise ArgumentError unless WebAuthn::COSE.key?(name)

            SigningKey.generate(algorithm: name) if name.start_with?("ML-DSA-")
            name.dup.freeze
          end.freeze
          allowed = origins.map { |v| origin(v, :rp) } + related_origins.map { |v| origin(v, :related) }
          @verifier = WebAuthn.new(@rp, allowed, top_origins.map { |v| origin(v, :top) },
                                   @verification, @algorithms)
          @clock = clock
          @store = store
          @challenges = challenges
          @limiter = rate_limiter || RateLimiter.new(clock: clock)
          @events = events
          @log_only = log_only
        end

        # Begin registering a discoverable credential for an authenticated user.
        # @example
        #   service = Udibo::OAuth2::Identity::PasskeyService.new(rp_id: "example.org", rp_name: "Example",
        #                                                         origins: ["https://example.org"])
        #   service.start_registration(user_id: "sam", name: "sam@example.org")[:options]
        def start_registration(user_id:, name:, display_name: nil)
          raise ArgumentError unless user_id.is_a?(String) && user_id.bytesize.between?(1, 64) && user_id.valid_encoding?

          limit_start("registration", user_id)
          records = @store.list(user_id)
          raise Error, "passkey_limit_reached" if records.size >= @limit

          options = {
            "rp" => { "id" => @rp, "name" => @name },
            "user" => { "id" => Crypto.base64url(user_id.b), "name" => name, "displayName" => display_name || name },
            "pubKeyCredParams" => @algorithms.map { |alg| { "type" => "public-key", "alg" => WebAuthn::COSE.fetch(alg) } },
            "attestation" => "none", "excludeCredentials" => descriptors(records),
            "authenticatorSelection" => { "residentKey" => "required", "requireResidentKey" => true,
                                          "userVerification" => @verification }
          }
          issue("registration", user_id, options)
        end

        # Consume a challenge and atomically add the verified credential.
        # @example
        #   service = Udibo::OAuth2::Identity::PasskeyService.new(rp_id: "example.org", rp_name: "Example",
        #                                                         origins: ["https://example.org"])
        #   service.finish_registration(ceremony_id: Udibo::OAuth2::Secret.new("missing"), user_id: "sam", response: {})
        def finish_registration(ceremony_id:, user_id:, response:, name: nil)
          row = take(ceremony_id)
          return refused("registration", "expired_challenge", user_id) unless row

          if row[:ceremony] == "registration" && row[:rp_id] == @rp && row[:user_id] == user_id
            verified = @verifier.registration(response, row[:challenge])
          end
          return refused("registration", "invalid", user_id) unless verified

          passkey = verified.except(:user_verified).merge(user_id: user_id.dup.freeze, rp_id: @rp,
                                                          name: label(name), created_at_ms: now_ms,
                                                          last_used_at_ms: nil).freeze
          case (outcome = @store.add(passkey, limit: @limit))
          when :added
            emit("passkey.registered", user_id: user_id, credential_id: passkey[:credential_id],
                                       multi_device: passkey[:multi_device])
            { status: "registered", passkey: passkey, user_verified: verified[:user_verified] }.freeze
          when :duplicate, :limit_reached then refused("registration", outcome.to_s, user_id)
          else raise TypeError, "invalid passkey store result"
          end
        end

        # Begin a discoverable or account-bound sign-in. Scope anonymous limits
        # to a trusted application session or network identifier; without a user
        # or rate_limit_key the built-in limiter is skipped, so throttle upstream.
        # @example
        #   service = Udibo::OAuth2::Identity::PasskeyService.new(rp_id: "example.org", rp_name: "Example",
        #                                                         origins: ["https://example.org"])
        #   service.start_authentication(rate_limit_key: "session")[:options]
        def start_authentication(user_id: nil, rate_limit_key: nil)
          limit_start("authentication", user_id, rate_limit_key)
          # @type var options: Hash[String, untyped]
          options = { "rpId" => @rp, "userVerification" => @verification }
          if user_id
            records = @store.list(user_id, rp_id: @rp)
            raise Error, "passkey_not_registered" if records.empty?

            options["allowCredentials"] = descriptors(records)
          end
          issue("authentication", user_id, options)
        end

        # Verify the signed assertion and commit its counter before returning a user.
        # @example
        #   service = Udibo::OAuth2::Identity::PasskeyService.new(rp_id: "example.org", rp_name: "Example",
        #                                                         origins: ["https://example.org"])
        #   service.finish_authentication(ceremony_id: Udibo::OAuth2::Secret.new("missing"), response: {})
        def finish_authentication(ceremony_id:, response:, user_id: nil, rate_limit_key: nil)
          row = take(ceremony_id)
          identifier = credential_id(response)
          bound = row && row[:user_id]
          account = user_id || bound
          key = (account || rate_limit_key) && "passkey:verify:#{bucket(account, rate_limit_key)}"
          throttle(@limiter, key, "passkey.verify.rate_limited", user_id: account, credential_id: identifier) if key
          return refused("verify", "expired_challenge", user_id, identifier) unless row
          if row[:ceremony] != "authentication" || row[:rp_id] != @rp || (user_id && user_id != bound)
            return refused("verify", "invalid", account, identifier)
          end

          stored = identifier && @store.find(identifier)
          return refused("verify", "unknown_passkey", bound, identifier) unless identifier && stored && stored[:rp_id] == @rp
          return refused("verify", "invalid", bound, identifier) if bound && stored[:user_id] != bound

          owner = stored.fetch(:user_id)
          verified = @verifier.assertion(response, row.fetch(:challenge), stored)
          return refused("verify", "invalid", owner, identifier) unless verified

          previous = stored.fetch(:sign_count)
          count = verified.fetch(:sign_count)
          if (previous.positive? || count.positive?) && count <= previous
            return refused("verify", "sign_count", owner, identifier)
          end

          used = now_ms
          backup = verified.fetch(:backed_up)
          committed = @store.record_use(identifier, previous: previous, sign_count: count, backed_up: backup,
                                                    used_at_ms: used, expected_key: stored.fetch(:public_key))
          return refused("verify", "replayed", owner, identifier) unless committed == true

          reset_limit(key) if key
          emit("passkey.verify.succeeded", user_id: owner, credential_id: identifier,
                                           user_verified: verified[:user_verified])
          updated = stored.merge(sign_count: count, backed_up: backup, last_used_at_ms: used).freeze
          { status: "verified", user_id: owner, passkey: updated, user_verified: verified[:user_verified] }.freeze
        end

        # Return this relying party's passkeys in registration order.
        # @example
        #   Udibo::OAuth2::Identity::PasskeyService.new(rp_id: "localhost", rp_name: "Dev",
        #                                               origins: ["http://localhost"]).list("sam")
        def list(user_id)
          @store.list(user_id, rp_id: @rp)
        end

        # Set the owner's display label.
        # @example
        #   Udibo::OAuth2::Identity::PasskeyService.new(rp_id: "localhost", rp_name: "Dev",
        #                                               origins: ["http://localhost"]).rename("sam", "id", "Phone")
        def rename(user_id, identifier, name)
          changed = @store.rename(user_id, identifier, label(name))
          emit("passkey.renamed", user_id: user_id, credential_id: identifier) if changed
          changed
        end

        # Remove a credential belonging to this user.
        # @example
        #   Udibo::OAuth2::Identity::PasskeyService.new(rp_id: "localhost", rp_name: "Dev",
        #                                               origins: ["http://localhost"]).remove("sam", "id")
        def remove(user_id, identifier)
          removed = @store.remove(user_id, identifier)
          emit("passkey.removed", user_id: user_id, credential_id: identifier) if removed
          removed
        end

        private

        def now_ms
          (@clock.now.to_r * 1000).floor
        end

        def host?(host)
          return false unless host.is_a?(String) && host.bytesize.between?(1, 253)

          host.split(".", -1).all? do |part|
            /\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/.match?(part) &&
              (!part.start_with?("xn--") || (SimpleIDN.to_ascii(SimpleIDN.to_unicode(part)) == part &&
               !SimpleIDN.to_unicode(part).ascii_only?))
          end
        rescue RangeError, ArgumentError, EncodingError
          false
        end

        def origin(value, kind)
          raise ArgumentError unless value.is_a?(String) && %r{\Ahttps?://[a-z0-9.-]+(?::[0-9]+)?\z}.match?(value)

          uri = URI.parse(value)
          raise ArgumentError unless uri.is_a?(URI::HTTP)

          host = uri.host.to_s
          raise ArgumentError unless host?(host) && uri.port.to_i.between?(1, 65_535) && uri.origin == value

          unless kind == :top
            raise ArgumentError unless uri.scheme == "https" || host == "localhost" || host.end_with?(".localhost")
            raise ArgumentError unless kind == :related || host == @rp || host.end_with?(".#{@rp}")
          end
          value.dup.freeze
        rescue URI::Error
          raise ArgumentError, "invalid WebAuthn origin"
        end

        def bucket(user, anonymous)
          user ? "user:#{user}" : "anonymous:#{anonymous}"
        end

        def limit_start(kind, user, anonymous = nil)
          return unless user || anonymous

          throttle(@limiter, "passkey:start:#{kind}:#{bucket(user, anonymous)}", "passkey.verify.rate_limited",
                   user_id: user)
        end

        def reset_limit(key)
          @limiter.reset(key)
        rescue StandardError
          nil
        end

        def issue(ceremony, user, options)
          challenge = @random.urlsafe_base64(32).freeze
          handle = Secret.new(@random.urlsafe_base64(32))
          @challenges.put(handle, { challenge: challenge, ceremony: ceremony, user_id: user,
                                    rp_id: @rp, expires_at_ms: now_ms + @ttl })
          { ceremony_id: handle, options: options.merge("challenge" => challenge, "timeout" => @ttl).freeze }.freeze
        end

        def take(handle)
          return if handle.expose.empty?

          row = @challenges.take(handle)
          row if row && now_ms < row.fetch(:expires_at_ms)
        end

        def label(name)
          value = Text.identifier(name || "").first[0, 64].to_s
          value.empty? ? "Passkey" : value.freeze
        end

        def descriptors(records)
          records.filter_map do |row|
            next unless row[:rp_id] == @rp

            { "type" => "public-key", "id" => row[:credential_id], "transports" => row[:transports] }
          end
        end

        def credential_id(response)
          identifier = response["id"] if response.is_a?(Hash)
          return unless identifier.is_a?(String) && identifier.bytesize.between?(1, 1364)

          Crypto.decode(identifier)
          identifier
        rescue ArgumentError
          nil
        end

        def refused(kind, reason, user, identifier = nil)
          emit("passkey.#{kind}.failed", user_id: user, credential_id: identifier, reason: reason)
          { status: "refused", reason: reason }.freeze
        end
      end
    end
  end
end
