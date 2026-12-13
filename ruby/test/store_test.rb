# frozen_string_literal: true

require_relative "test_helper"

class StoreTest < Minitest::Test
  Model = Data.define(:id)
  Testing = Udibo::OAuth2::Testing
  Kit = Testing::Contracts
  USERS = Testing::MemoryUserService.new
  CLIENTS = Testing::MemoryClientService.new
  OPTIONS = { user: USERS.add(Model.new("one")), other_user: USERS.add(Model.new("two")),
              client: CLIENTS.add(Model.new("app")), other_client: CLIENTS.add(Model.new("second")) }.freeze
  %i[token_store token_rotation token_reader token_exchange dpop_token_storage].each do |name|
    cases = Kit.public_send(name, **OPTIONS) do |clock|
      Testing::MemoryTokenStore.new(users: USERS, clients: CLIENTS, clock: clock)
    end
    Kit.minitest(self, cases)
  end

  %i[code_exchange device_code_exchange].each do |name|
    cases = Kit.public_send(name, **OPTIONS.slice(:client, :user)) do |clock|
      options = { users: USERS, clients: CLIENTS, clock: clock }
      codes = Testing::MemoryAuthorizationCodeService.new(**options)
      devices = Testing::MemoryDeviceAuthorizationService.new(**options)
      [Testing::MemoryTokenStore.new(**options, codes: codes, devices: devices), codes, devices]
    end
    Kit.minitest(self, cases)
  end

  def test_invalid_records
    oauth = Udibo::OAuth2
    store = Testing::MemoryTokenStore.new(clients: CLIENTS, users: USERS)
    secret = oauth::Secret.new("example")
    options = { access_token: secret, client: OPTIONS.fetch(:client) }
    assert_raises(ArgumentError) { oauth::Token.new(**options, access_token: "raw") }
    assert_raises(ArgumentError) { oauth::Token.new(**options, user: Model.new(nil)) }
    assert_raises(ArgumentError) { oauth::Token.new(**options, client: Model.new("")) }
    assert_raises(ArgumentError) { oauth::Token.new(**options, scope: "read") }
    assert_raises(ArgumentError) { oauth::RefreshToken.new(**options, refresh_token: "raw") }
    assert_raises(ArgumentError) { oauth::CodeExchange.new(:exchanged) }
    assert_raises(ArgumentError) { oauth::CodeExchange.new(:claimed, error: IOError.new) }
    assert_raises(ArgumentError) { oauth::CodeExchange.new(:refused) }
    assert_raises(ArgumentError) { store.revoke("test", token_type: :unknown) }
    token = oauth::Token.new(**options)
    assert_raises(ArgumentError) { store.save_refresh_token(token) }
    assert_raises(ArgumentError) { store.save(oauth::RefreshToken.new(**options, refresh_token: secret)) }
    store.save(token)
    assert_raises(ArgumentError) { store.save(token) }
    refute_includes store.inspect, secret.expose
  end
end
