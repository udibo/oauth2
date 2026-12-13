# frozen_string_literal: true

module Udibo
  module OAuth2
    module Identity
      # Purpose-bound single-use links. Only their digests reach the store.
      class TokenFlowService
        # Bind the service to an atomic store and the application's clock.
        # @example
        #   Udibo::OAuth2::Identity::TokenFlowService.new
        def initialize(store: MemoryTokenFlowStore.new, clock: Clock.new)
          @store = store
          @clock = clock
        end

        # Issue a wrapped token with an absolute expiration time in milliseconds.
        # @example
        #   links = Udibo::OAuth2::Identity::TokenFlowService.new
        #   links.create(purpose: "invite", subject: "sam", ttl_ms: 60_000, invalidate_existing: true)
        def create(purpose:, subject:, ttl_ms:, data: nil, invalidate_existing: false)
          raise ArgumentError unless [purpose, subject].all? { |v| v.is_a?(String) && !v.empty? }
          raise ArgumentError unless ttl_ms.is_a?(Integer) && ttl_ms.positive?
          raise ArgumentError unless [true, false].include?(invalidate_existing)
          raise ArgumentError unless data.nil? || data.is_a?(Hash)

          token = Crypto.random_token
          now = now_ms
          row = { purpose: purpose.dup.freeze, subject: subject.dup.freeze, created_at_ms: now, expires_at_ms: now + ttl_ms,
                  digest: digest(token), data: data && SessionRecord.snapshot(data) }.freeze
          invalidate_existing ? @store.replace_pending(row) : @store.save(row)
          { token: token, expires_at_ms: now + ttl_ms }.freeze
        end

        # Remove all pending links for one account and purpose.
        # @example
        #   Udibo::OAuth2::Identity::TokenFlowService.new.invalidate(purpose: "invite", subject: "sam")
        def invalidate(purpose:, subject:)
          @store.delete_by_subject(subject, purpose)
        end

        # Check validity without claiming a link. Keep status details out of unauthenticated responses.
        # @example
        #   Udibo::OAuth2::Identity::TokenFlowService.new.status(purpose: "invite", token: Udibo::OAuth2::Secret.new("bad"))
        def status(purpose:, token:)
          record = @store.get(digest(token)) unless token.expose.empty?
          return { status: "invalid" }.freeze unless record && record[:purpose] == purpose
          return { status: "consumed" }.freeze if record[:consumed_at_ms]
          return { status: "expired" }.freeze if now_ms >= record.fetch(:expires_at_ms)

          { status: "valid", subject: record.fetch(:subject), data: record[:data] }.freeze
        end

        # Resolve a live link for display. Only consume grants a single caller access.
        # @example
        #   links = Udibo::OAuth2::Identity::TokenFlowService.new
        #   issued = links.create(purpose: "invite", subject: "sam", ttl_ms: 60_000)
        #   links.validate(purpose: "invite", token: issued.fetch(:token))
        def validate(purpose:, token:)
          result = status(purpose: purpose, token: token)
          result.except(:status).freeze if result[:status] == "valid"
        end

        # Atomically claim a live link or return nil if another caller won.
        # @example
        #   links = Udibo::OAuth2::Identity::TokenFlowService.new
        #   issued = links.create(purpose: "invite", subject: "sam", ttl_ms: 60_000)
        #   links.consume(purpose: "invite", token: issued.fetch(:token))
        def consume(purpose:, token:)
          result = validate(purpose: purpose, token: token)
          result if result && @store.mark_consumed(digest(token), now_ms: now_ms) == true
        end

        private

        def now_ms
          (@clock.now.to_r * 1000).floor
        end

        def digest(token)
          Crypto.base64url(OpenSSL::Digest::SHA256.digest(token.expose))
        end
      end
    end
  end
end
