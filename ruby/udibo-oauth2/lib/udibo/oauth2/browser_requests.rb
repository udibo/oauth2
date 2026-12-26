# frozen_string_literal: true

module Udibo
  module OAuth2
    # Create one instance per BFF. Each browser gets its own pending state
    # budget. Keys are digests and verifiers stay wrapped across storage calls.
    class MemoryBrowserRequests
      # Bound the browser count and pending sign-ins per browser.
      # @example
      #   Udibo::OAuth2::MemoryBrowserRequests.new(browsers: 200, limit: 10)
      def initialize(browsers: 10_000, limit: 100, clock: Clock.new)
        raise ArgumentError unless [browsers, limit].all? { |n| n.is_a?(Integer) && n.positive? }

        @capacity = browsers
        @clock = clock
        @limit = limit
        @lock = Mutex.new
        @records = {}
      end

      # Return the shared store. A custom factory may bind to the current request.
      # @example
      #   request = Udibo::OAuth2::Request.new(method: "GET", url: "https://app.example/auth/login")
      #   Udibo::OAuth2::MemoryBrowserRequests.new.call(request)
      def call(_request)
        self
      end

      # Store a pending request. Only a recognized browser can reuse its cookie.
      # @example
      #   secret = Udibo::OAuth2::Secret
      #   Udibo::OAuth2::MemoryBrowserRequests.new.save(nil, secret.new("state"), {
      #     created_at: Time.at(0), code_verifier: secret.new("example")})
      def save(browser, state, record)
        @lock.synchronize do
          key = if browser && @records.key?(digest(browser))
                  browser
                else
                  if @records.size >= @capacity
                    cutoff = @clock.now - 600
                    return Secret.new(SecureRandom.urlsafe_base64(32)) if record.fetch(:created_at) <= cutoff

                    @records.delete_if do |_, rows|
                      rows.delete_if { |_, row| row.fetch(:created_at) <= cutoff }
                      rows.empty?
                    end
                  end
                  @records.shift while @records.size >= @capacity
                  Secret.new(SecureRandom.urlsafe_base64(32))
                end
          bucket = (@records[digest(key)] ||= {})
          if bucket.size >= @limit
            cutoff = @clock.now - 600
            return key if record.fetch(:created_at) <= cutoff

            bucket.delete_if { |_, row| row.fetch(:created_at) <= cutoff }
          end
          bucket.delete(digest(state))
          bucket.shift while bucket.size >= @limit
          bucket[digest(state)] = AuthRequestRecord.restore(AuthRequestRecord.stored(record))
          key
        end
      end

      # Consume once. Return the record and whether the browser has other sign-ins.
      # @example
      #   secret = Udibo::OAuth2::Secret
      #   Udibo::OAuth2::MemoryBrowserRequests.new.take(secret.new("browser"), secret.new("state"))
      def take(browser, state)
        @lock.synchronize do
          key = digest(browser)
          bucket = @records[key]
          return unless bucket

          record = bucket.delete(digest(state))
          return unless record

          @records.delete(key) if bucket.empty?
          [record, !bucket.empty?]
        end
      end

      private

      def digest(key)
        OpenSSL::Digest::SHA256.digest(key.expose)
      end
    end
  end
end
