# frozen_string_literal: true

require_relative "test_helper"

class DeviceTest < Minitest::Test
  Model = Data.define(:id)
  Testing = Udibo::OAuth2::Testing
  Kit = Testing::Contracts
  USERS = Testing::MemoryUserService.new
  CLIENTS = Testing::MemoryClientService.new
  USER = USERS.add(Model.new("one"))
  OTHER = USERS.add(Model.new("two"))
  CLIENT = CLIENTS.add(Model.new("app"))
  CASES = Kit.device_authorization_service(client: CLIENT, user: USER, other: OTHER) do
    Testing::MemoryDeviceAuthorizationService.new(users: USERS, clients: CLIENTS)
  end
  Kit.minitest(self, CASES)

  def test_decision_key_keeps_credentials_wrapped
    secret = Udibo::OAuth2::Secret
    device = Udibo::OAuth2::DeviceAuthorization
    fields = { user_code: secret.new("sample"), client: CLIENT, expires_at: Time.at(10) }
    key = device.new(**fields, device_code: secret.new("device")).key

    assert_instance_of secret, key.fetch(:device_code)
    assert_same fields.fetch(:user_code), device.new(**fields, device_code: secret.new("")).key.fetch(:user_code)
  end

  def test_bad_configuration
    assert_raises(ArgumentError) { Kit.device_authorization_service(client: CLIENT, user: USER, other: USER) }
    store = Testing::MemoryDeviceAuthorizationService.new(users: USERS, clients: CLIENTS)
    assert_raises(ArgumentError) { store.revoke(device_code: "d", user_code: "u") }
    assert_raises(ArgumentError) { store.revoke }
    assert_raises(ArgumentError) { Testing::MemoryDeviceAuthorizationService.new(users: USERS, clients: CLIENTS, interval_seconds: -1) }
  end
end
