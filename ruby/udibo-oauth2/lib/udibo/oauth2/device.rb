# frozen_string_literal: true

module Udibo
  module OAuth2
    # An immutable snapshot of one RFC 8628 authorization.
    class DeviceAuthorization
      # Device credential, empty when only the user code was presented.
      # @example
      #   secret = Udibo::OAuth2::Secret
      #   Udibo::OAuth2::DeviceAuthorization.new(device_code: secret.new("d"), user_code: secret.new("u"),
      #                                         client: Data.define(:id).new("app"), expires_at: Time.at(1)).device_code
      attr_reader :device_code

      # User credential, empty when only the device code was presented.
      # @example
      #   secret = Udibo::OAuth2::Secret
      #   Udibo::OAuth2::DeviceAuthorization.new(device_code: secret.new("d"), user_code: secret.new("u"),
      #                                         client: Data.define(:id).new("app"), expires_at: Time.at(1)).user_code
      attr_reader :user_code

      # Application requesting authorization.
      # @example
      #   secret = Udibo::OAuth2::Secret
      #   Udibo::OAuth2::DeviceAuthorization.new(device_code: secret.new("d"), user_code: secret.new("u"),
      #                                         client: Data.define(:id).new("app"), expires_at: Time.at(1)).client
      attr_reader :client

      # Exclusive deadline for approval.
      # @example
      #   secret = Udibo::OAuth2::Secret
      #   Udibo::OAuth2::DeviceAuthorization.new(device_code: secret.new("d"), user_code: secret.new("u"),
      #                                         client: Data.define(:id).new("app"), expires_at: Time.at(1)).expires_at
      attr_reader :expires_at

      # Requested or approved scope.
      # @example
      #   secret = Udibo::OAuth2::Secret
      #   Udibo::OAuth2::DeviceAuthorization.new(device_code: secret.new("d"), user_code: secret.new("u"),
      #                                         client: Data.define(:id).new("app"), expires_at: Time.at(1)).scope
      attr_reader :scope

      # Approving user, if authorized.
      # @example
      #   secret = Udibo::OAuth2::Secret
      #   Udibo::OAuth2::DeviceAuthorization.new(device_code: secret.new("d"), user_code: secret.new("u"),
      #                                         client: Data.define(:id).new("app"), expires_at: Time.at(1)).user
      attr_reader :user

      # Minimum seconds between polls.
      # @example
      #   secret = Udibo::OAuth2::Secret
      #   Udibo::OAuth2::DeviceAuthorization.new(device_code: secret.new("d"), user_code: secret.new("u"),
      #                                         client: Data.define(:id).new("app"), expires_at: Time.at(1)).interval
      attr_reader :interval

      # Time of the previous poll.
      # @example
      #   secret = Udibo::OAuth2::Secret
      #   Udibo::OAuth2::DeviceAuthorization.new(device_code: secret.new("d"), user_code: secret.new("u"),
      #                                         client: Data.define(:id).new("app"), expires_at: Time.at(1)).last_polled
      attr_reader :last_polled

      # Whether the user refused access.
      # @example
      #   secret = Udibo::OAuth2::Secret
      #   Udibo::OAuth2::DeviceAuthorization.new(device_code: secret.new("d"), user_code: secret.new("u"),
      #                                         client: Data.define(:id).new("app"), expires_at: Time.at(1)).denied
      attr_reader :denied

      # Create a snapshot. A denied authorization cannot have a user.
      # @example
      #   secret = Udibo::OAuth2::Secret
      #   Udibo::OAuth2::DeviceAuthorization.new(device_code: secret.new("d"), user_code: secret.new("u"),
      #                                         client: Data.define(:id).new("app"), expires_at: Time.at(1))
      def initialize(device_code:, user_code:, client:, expires_at:, scope: nil, user: nil, interval: 5, last_polled: nil,
                     denied: false)
        raise ArgumentError, "expected secrets" unless device_code.is_a?(Secret) && user_code.is_a?(Secret)
        raise ArgumentError, "missing credential" if device_code.expose.empty? && user_code.expose.empty?
        raise ArgumentError, "invalid polling interval" unless interval.is_a?(Integer) && interval.positive?
        raise ArgumentError, "conflicting decision" if user && denied
        raise ArgumentError, "invalid user" if user && !(user.id.is_a?(String) && !user.id.empty?)
        raise ArgumentError, "invalid client" unless client.id.is_a?(String) && !client.id.empty?

        @device_code = device_code
        @user_code = user_code
        @client = client
        @expires_at = expires_at.getutc.freeze
        @scope = scope
        @user = user
        @interval = interval
        @last_polled = last_polled&.getutc&.freeze
        @denied = denied
        freeze
      end

      # Select the credential the store returned. Unwrap only at the store call.
      # @example
      #   secret = Udibo::OAuth2::Secret
      #   record = Udibo::OAuth2::DeviceAuthorization.new(device_code: secret.new(""), user_code: secret.new("u"),
      #     client: Data.define(:id).new("app"), expires_at: Time.at(1))
      #   record.key
      def key
        device_code.expose.empty? ? { user_code: user_code }.freeze : { device_code: device_code }.freeze
      end

      # Whether approval is recorded. Check expiry separately before issuance.
      # @example
      #   secret = Udibo::OAuth2::Secret
      #   Udibo::OAuth2::DeviceAuthorization.new(device_code: secret.new("d"), user_code: secret.new("u"),
      #                                         client: Data.define(:id).new("app"), expires_at: Time.at(1)).authorized?
      def authorized?
        !nil.equal?(@user)
      end
    end

    # Stores accept exactly one device_code or user_code keyword per update.
    # A refusal to approve or deny raises DeviceDecisionError.
    module DeviceAuthorizationService
    end

    # The record is missing, expired, already decided or no longer resolves.
    class DeviceDecisionError < StandardError
    end
  end
end
