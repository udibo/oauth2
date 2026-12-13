# frozen_string_literal: true

module Udibo
  module OAuth2
    module Identity
      # Account operations with mail delivery. The delivery callable receives
      # a frozen message containing a wrapped token or code. Never log its contents.
      class MailService < Service
        LIFETIME = { "password_reset" => 3_600_000, "account_unlock" => 3_600_000,
                     "email_verification" => 86_400_000, "signin_link" => 900_000 }.freeze
        private_constant :LIFETIME

        # Configure mail storage and delivery. Supply an OTP store to enable codes.
        # @example
        #   Udibo::OAuth2::Identity::MailService.new(users: Object.new, delivery: ->(message) {})
        def initialize(users:, delivery:, tokens: MemoryTokenFlowStore.new, otp: nil, digits: 6, max_attempts: 5,
                       ttl_ms: 600_000, clock: Clock.new, mail_limiter: nil, **)
          super(users: users, **)
          raise ArgumentError unless [digits, max_attempts, ttl_ms].all? { |n| n.is_a?(Integer) && n.positive? }
          raise ArgumentError if digits > 64 || !delivery.respond_to?(:call)

          @accounts = users
          @clock = clock
          @mail_limiter = mail_limiter || @limiter || RateLimiter.new(clock: clock)
          @delivery = delivery
          @tokens = tokens
          @otp = otp
          @digits = digits
          @attempts = max_attempts
          @ttl = ttl_ms
        end

        # Request a reset without disclosing whether the address exists.
        # @example
        #   users = Object.new
        #   def users.find_by_email(email) = nil
        #   service = Udibo::OAuth2::Identity::MailService.new(users: users, delivery: ->(message) {})
        #   service.request_password_reset("sam@example.org")
        def request_password_reset(email)
          request("password_reset", email, nil)
        end

        # Spend a reset link and atomically replace credentials and revoke sessions.
        # @example
        #   service = Udibo::OAuth2::Identity::MailService.new(users: Object.new, delivery: ->(message) {})
        #   secret = Udibo::OAuth2::Secret
        #   service.reset_password(token: secret.new("invalid"), password: secret.new("example text"))
        def reset_password(token:, password:)
          check_password(password)
          result = spend("password_reset", token)
          return unless result[:status] == "success"

          user = result.fetch(:user_id)
          begin
            count = @accounts.reset_credential(user, @passwords.create(password))
          rescue StandardError
            emit("password_reset.failed", reason: "credential_write_failed", user_id: user)
            raise
          end
          revoke_passwordless(user, result.fetch(:email))
          begin
            @lockout&.reset(user)
          rescue StandardError
            emit("password_reset.failed", reason: "lockout_reset_failed", user_id: user)
            raise
          end
          emit("password_reset.completed", user_id: user, sessions_revoked: count)
          user
        end

        # Request verification after sign-up or from an authenticated session.
        # @example
        #   service = Udibo::OAuth2::Identity::MailService.new(users: Object.new, delivery: ->(message) {})
        #   service.request_email_verification(user_id: "sam", email: "sam@example.org")
        def request_email_verification(user_id:, email:)
          addressed("email_verification", user_id, email)
        end

        # Verify only in a session belonging to the account named by the link.
        # @example
        #   service = Udibo::OAuth2::Identity::MailService.new(users: Object.new, delivery: ->(message) {})
        #   service.verify_email(Udibo::OAuth2::Secret.new("invalid"), session_user_id: nil)
        def verify_email(token, session_user_id:)
          result = spend("email_verification", token) do |row|
            return { status: "sign-in-required" }.freeze unless session_user_id
            return { status: "wrong-account" }.freeze unless row[:subject] == session_user_id

            @accounts.mark_email_verified(session_user_id, row[:email])
          end
          emit("email_verification.completed", **result.except(:status)) if result[:status] == "success"
          result
        end

        # Issue an unlock link to the stored account address.
        # @example
        #   service = Udibo::OAuth2::Identity::MailService.new(users: Object.new, delivery: ->(message) {})
        #   service.request_account_unlock(user_id: "sam", email: "sam@example.org")
        def request_account_unlock(user_id:, email:)
          addressed("account_unlock", user_id, email)
        end

        # Clear a lock only after claiming a valid link.
        # @example
        #   service = Udibo::OAuth2::Identity::MailService.new(users: Object.new, delivery: ->(message) {})
        #   service.unlock_account(Udibo::OAuth2::Secret.new("invalid"))
        def unlock_account(token)
          result = spend("account_unlock", token)
          if result[:status] == "success"
            @lockout&.reset(result[:user_id])
            emit("account_unlock.completed", user_id: result[:user_id])
          end
          result.except(:email).freeze
        end

        # Bind a sign-in link to the initiating browser with a SHA-256 challenge.
        # @example
        #   users = Object.new
        #   def users.find_by_email(email) = nil
        #   service = Udibo::OAuth2::Identity::MailService.new(users: users, delivery: ->(message) {})
        #   service.request_sign_in_link("sam@example.org", binding: nil)
        def request_sign_in_link(email, binding: nil)
          raise ArgumentError if binding && !/\A[A-Za-z0-9_-]{43}\z/.match?(binding)

          request("signin_link", email, binding)
        end

        # Refuse a mismatched browser without spending the link.
        # @example
        #   service = Udibo::OAuth2::Identity::MailService.new(users: Object.new, delivery: ->(message) {})
        #   service.consume_sign_in_link(Udibo::OAuth2::Secret.new("invalid"), nonce: nil)
        def consume_sign_in_link(token, nonce:, require_binding: false)
          result = spend("signin_link", token) do |row|
            binding = row[:binding]
            matches = binding ? Identity.verify_sign_in_link_binding?(nonce: nonce, binding: binding) : !require_binding
            unless matches
              emit("signin_link.failed", reason: "other_browser")
              return { status: "other-browser" }.freeze
            end
          end
          emit("signin_link.consumed", user_id: result[:user_id]) if result[:status] == "success"
          result
        end

        # Deliver a fresh short-lived passcode to the stored address.
        # @example
        #   users = Object.new
        #   def users.find_by_email(email) = nil
        #   otp = Udibo::OAuth2::Identity::MemoryOtpStore.new
        #   service = Udibo::OAuth2::Identity::MailService.new(users: users, otp: otp, delivery: ->(message) {})
        #   service.request_sign_in_code("sam@example.org")
        def request_sign_in_code(email)
          raise ArgumentError, "configure an OTP store" unless @otp

          request("signin_code", email, nil)
        end

        # Count each guess before checking the code. Every refusal has the same public status.
        # @example
        #   users = Object.new
        #   def users.find_by_email(email) = nil
        #   otp = Udibo::OAuth2::Identity::MemoryOtpStore.new
        #   service = Udibo::OAuth2::Identity::MailService.new(users: users, otp: otp, delivery: ->(message) {})
        #   service.verify_sign_in_code(email: "sam@example.org", code: Udibo::OAuth2::Secret.new("000000"))
        def verify_sign_in_code(email:, code:)
          raise ArgumentError, "configure an OTP store" unless @otp

          address = Text.identifier(email).first
          key = "otp:#{Text.email_fold(address)}"
          throttle(@mail_limiter, key, "signin_code.rate_limited", email: address)
          user = @accounts.find_by_email(address)
          stored = user && @accounts.email_of(user.id)
          reason = check_code(Text.email_fold(stored || address), code, user&.id)
          reason = "unknown_email" if stored.to_s.empty?
          unless user && !reason
            emit("signin_code.failed", email: address, reason: reason)
            return { status: "invalid" }.freeze
          end
          begin
            @mail_limiter.reset(key)
          rescue StandardError
            # The code is already spent.
          end
          emit("signin_code.verified", user_id: user.id)
          { status: "success", user_id: user.id }.freeze
        end

        private

        def revoke_passwordless(user, email)
          begin
            @tokens.delete_by_subject(user, "signin_link")
          rescue StandardError
            # The credential transaction already committed. Still revoke codes.
          end
          @otp&.invalidate(Text.email_fold(email), "signin")
        rescue StandardError
          nil
        end

        def now_ms
          (@clock.now.to_r * 1000).floor
        end

        def digest(secret)
          Crypto.base64url(OpenSSL::Digest::SHA256.digest(secret.expose))
        end

        def addressed(flow, user, email)
          throttle(@mail_limiter, "#{flow}:#{user}", "#{flow}.rate_limited", user_id: user, email: email)
          issue(flow, user, email, nil)
        end

        def request(flow, email, binding)
          address = Text.identifier(email).first.freeze
          throttle(@mail_limiter, "#{flow}:#{Text.email_fold(address)}", "#{flow}.rate_limited", email: address)
          start = @elapsed_clock.monotonic_seconds
          user = @accounts.find_by_email(address)
          begin
            target = user && @accounts.email_of(user.id)
            if user && target && !Text.identifier(target).first.empty?
              issue(flow, user.id, target, binding)
            else
              emit("#{flow}.requested", email: address)
            end
          rescue StandardError
            emit("credential_mint.failed", flow: flow, error: "credential unavailable")
          ensure
            hold(start)
          end
          nil
        end

        def issue(flow, user, email, binding)
          kind = flow.sub("signin", "sign_in")
          # @type var message: Hash[Symbol, untyped]
          message = { kind: kind, to: email.dup.freeze, user_id: user.dup.freeze }
          if flow == "signin_code"
            identifier = mint_code(message)
          else
            token = Secret.new(SecureRandom.urlsafe_base64(32))
            identifier = digest(token)
            deadline = now_ms + LIFETIME.fetch(flow)
            @tokens.replace_pending({ digest: identifier, subject: user, purpose: flow, email: email,
                                      expires_at_ms: deadline, binding: binding })
            message[:token] = token
            message[:expires_at_ms] = deadline
            message[:binding] = binding if flow == "signin_link"
          end
          deliver(message.freeze, identifier)
          emit("#{flow}.requested", email: email, user_id: user)
          nil
        end

        def deliver(message, identifier)
          @delivery.call(message)
        rescue StandardError
          invalidated = begin
            message[:code] ? @otp.invalidate_by_id(identifier) : @tokens.mark_consumed(identifier, now_ms: now_ms)
          rescue StandardError
            false
          end
          hook = "send#{message.fetch(:kind).split('_').map(&:capitalize).join}"
          emit("delivery.failed", hook: hook, invalidated: invalidated == true, error: "delivery unavailable")
        end

        def spend(flow, token)
          identifier = digest(token)
          row = @tokens.get(identifier)
          return refusal(flow, "invalid") unless row && row[:purpose] == flow && !row[:consumed_at_ms]
          return refusal(flow, "expired") if now_ms >= row.fetch(:expires_at_ms)

          if flow != "email_verification" && @accounts.find_by_email(row.fetch(:email))&.id != row.fetch(:subject)
            return refusal(flow, "invalid")
          end

          yield row if block_given?
          return refusal(flow, "invalid") unless @tokens.mark_consumed(identifier, now_ms: now_ms) == true

          { status: "success", user_id: row.fetch(:subject), email: row.fetch(:email) }.freeze
        end

        def refusal(flow, reason)
          emit("#{flow}.failed", reason: flow == "password_reset" ? "invalid_token" : reason)
          { status: reason }.freeze
        end

        def mint_code(message)
          address = Text.email_fold(message.fetch(:to))
          identifier = SecureRandom.hex(16)
          code = Secret.new(SecureRandom.random_number(10**@digits).to_s.rjust(@digits, "0"))
          deadline = now_ms + @ttl
          @otp.create({ id: identifier, email: address, purpose: "signin", subject: message.fetch(:user_id),
                        digest: code_hash(address, code), expires_at_ms: deadline, max_attempts: @attempts, attempts: 0 })
          message[:code] = code
          message[:expires_at_ms] = deadline
          identifier
        end

        def code_hash(address, code)
          digits = code.expose.gsub(/[[:space:]]/, "")
          Secret.new(OpenSSL::Digest.digest("SHA256", "signin\n#{address}\n#{digits}"))
        end

        def check_code(address, code, user)
          submitted = code_hash(address, code)
          row = @otp.find_active(address, "signin")
          return "invalid" unless row && row[:subject] == user
          return "expired" if now_ms >= row.fetch(:expires_at_ms)

          identifier = row.fetch(:id)
          count = @otp.record_attempt(identifier)
          return "invalid" unless count.is_a?(Integer) && count.positive?

          limit = row.fetch(:max_attempts)
          if count <= limit && row.fetch(:digest).matches?(submitted.expose)
            return @otp.consume(identifier, now_ms: now_ms) == true ? nil : "invalid"
          end
          return "invalid" if count < limit

          @otp.invalidate(address, "signin", expected: identifier)
          "locked"
        end
      end
    end
  end
end
