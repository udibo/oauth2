# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # An isolated authorization server and transport for integration tests.
      class MemoryAuthorizationServer
        # The handler mounted by this fixture.
        # @example
        #   Udibo::OAuth2::Testing::MemoryAuthorizationServer.new.server
        attr_reader :server

        # Service instances available for seeding and inspecting test state.
        # @example
        #   Udibo::OAuth2::Testing::MemoryAuthorizationServer.new.services.fetch(:clients)
        attr_reader :services

        # Seed users and clients using the keywords their memory services accept.
        # An explicit login callback selects the approving user for code flows.
        # @example
        #   fixture = Udibo::OAuth2::Testing::MemoryAuthorizationServer.new(
        #     users: [{user: Data.define(:id).new("person")}],
        #     login: ->(_client, _params) { {"user"=>"person", "approve"=>"requested"} })
        #   fixture.services.fetch(:users).get("person")
        def initialize(issuer: "https://issuer.example", clock: Clock.new, users: [], clients: [],
                       authorization_code: true, refresh_token: true, client_credentials: true,
                       device_code: true, password: false, verification_uri: nil, login: nil, **)
          @issuer = issuer.delete_suffix("/").freeze
          people = MemoryUserService.new
          apps = MemoryClientService.new(users: people)
          users.each { |row| people.add(row.fetch(:user), **row.except(:user)) }
          clients.each { |row| apps.add(row.fetch(:client), **row.except(:client)) }
          codes = MemoryAuthorizationCodeService.new(users: people, clients: apps, clock: clock)
          devices = MemoryDeviceAuthorizationService.new(users: people, clients: apps, clock: clock)
          tokens = MemoryTokenStore.new(users: people, clients: apps, codes: codes, devices: devices, clock: clock)
          @services = { users: people, clients: apps, codes: codes, devices: devices, tokens: tokens }.freeze
          login ||= ->(_, _) {}
          @server = AuthorizationServer.new(
            issuer: @issuer, clock: clock, users: people, clients: apps, codes: codes, devices: devices, tokens: tokens,
            login: login, authorization_code: authorization_code, refresh_token: refresh_token,
            client_credentials: client_credentials, device_code: device_code, password: password,
            verification_uri: verification_uri || "#{@issuer}/verify", **
          )
        end

        # Use as the transport of a DirectClient. Never forward an unknown destination.
        # @example
        #   fixture = Udibo::OAuth2::Testing::MemoryAuthorizationServer.new
        #   request = Udibo::OAuth2::Request.new(method: "GET", url: "https://issuer.example/.well-known/openid-configuration")
        #   fixture.call(request)
        def call(request, timeout: 10, max_bytes: 65_536)
          raise ArgumentError unless timeout.positive? && request.url.start_with?("#{@issuer}/")

          answer = @server.call(request)
          raise ResponseTooLarge, "response exceeds limit" if answer.body.bytesize > max_bytes

          answer
        end
      end
    end
  end
end
