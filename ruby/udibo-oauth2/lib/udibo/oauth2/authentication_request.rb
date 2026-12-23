# frozen_string_literal: true

module Udibo
  module OAuth2
    # OpenID Connect authentication requirements passed to the login UI.
    class AuthenticationRequest
      # Values advertised by default in provider metadata.
      PROMPTS = %w[none login consent].freeze

      # Requested interactions, in order.
      # @example
      #   Udibo::OAuth2::AuthenticationRequest.new("prompt" => "login").prompt
      attr_reader :prompt

      # Maximum age in seconds, or nil when no freshness was requested.
      # @example
      #   Udibo::OAuth2::AuthenticationRequest.new("max_age" => "60").max_age
      attr_reader :max_age

      # Preferred authentication contexts, in order.
      # @example
      #   Udibo::OAuth2::AuthenticationRequest.new("acr_values" => "mfa pwd").acr_values
      attr_reader :acr_values

      # Read already deduplicated authorization parameters.
      # @example
      #   Udibo::OAuth2::AuthenticationRequest.new("prompt" => "consent")
      def initialize(params)
        @prompt = values(params["prompt"])
        @acr_values = values(params["acr_values"])
        if !(@prompt - PROMPTS).empty? || (@prompt.include?("none") && @prompt.length > 1)
          raise Error.new(code: "invalid_request")
        end

        age = params["max_age"]
        if age && age != ""
          unless age.is_a?(String) && /\A[0-9]+\z/.match?(age) && age.to_i <= 9_007_199_254_740_991
            raise Error.new(code: "invalid_request")
          end

          @max_age = age.to_i
        end
        freeze
      end

      # Check a login result against the same rules as the code endpoint.
      # Record auth_time at authentication, never when reading a session.
      # @example
      #   request = Udibo::OAuth2::AuthenticationRequest.new("max_age" => "300")
      #   clock = Udibo::OAuth2::Clock.new
      #   request.satisfied_by?({ "auth_time" => clock.now.to_i }, clock: clock)
      def satisfied_by?(login, clock: Clock.new)
        limit = @max_age
        return false if (@prompt.include?("login") || limit&.zero?) && login["reauthenticated"] != true
        return true unless limit

        authenticated = login["auth_time"]
        return false unless (authenticated.is_a?(Integer) || authenticated.is_a?(Float)) && authenticated.finite?

        elapsed = clock.now.to_i - authenticated.to_f
        elapsed >= -60 && (limit.zero? || elapsed <= limit)
      end

      private

      def values(raw)
        raw = "" if raw.nil?
        raise Error.new(code: "invalid_request") unless raw.is_a?(String)

        raw.split(/ /).reject(&:empty?).uniq.each(&:freeze).freeze
      end
    end
  end
end
