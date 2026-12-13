# frozen_string_literal: true

require_relative "test_helper"
require "delegate"

class TransactionsTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Testing = OAuth::Testing
  Client = Data.define(:id, :token_endpoint_auth_method, :grant_types, :access_token_format, :dpop_bound_access_tokens)
  User = Data.define(:id)
  class Fixture
    attr_reader :client, :user, :server

    def initialize(clock, hook)
      clients = Testing::MemoryClientService.new
      users = Testing::MemoryUserService.new
      @client = clients.add(Client.new("app", "none", %w[authorization_code refresh_token], "opaque", false))
      @user = users.add(User.new("person"))
      options = { users: users, clients: clients, clock: clock }
      codes = Testing::MemoryAuthorizationCodeService.new(**options)
      devices = Testing::MemoryDeviceAuthorizationService.new(**options)
      tokens = Testing::MemoryTokenStore.new(**options, codes: codes, devices: devices, claim_hook: hook)
      @stores = [tokens, codes, devices]
      @server = OAuth::AuthorizationServer.new(**options, issuer: "https://issuer.example", login: ->(*) {},
                                                          codes: codes, tokens: tokens, authorization_code: true,
                                                          refresh_token: true)
    end

    def open
      handles = @stores.map { |store| SimpleDelegator.new(store) }
      yield(*handles)
    ensure
      handles.each { |handle| handle.__setobj__(nil) }
    end
  end

  Testing::Contracts.minitest(self, Testing::Contracts.transactions { |clock, hook| Fixture.new(clock, hook) })
end
