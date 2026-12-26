# frozen_string_literal: true

require_relative "test_helper"

class AuthorizationCodeTest < Minitest::Test
  Model = Data.define(:id)
  Testing = Udibo::OAuth2::Testing
  Kit = Testing::Contracts
  USERS = Testing::MemoryUserService.new
  CLIENTS = Testing::MemoryClientService.new
  CLOCK = Testing::ManualClock.new(now: Time.at(123))
  USER = USERS.add(Model.new("user"))
  CLIENT = CLIENTS.add(Model.new("client"))
  CASES = Kit.authorization_code_service(client: CLIENT, user: USER, clock: CLOCK, supports_dpop_jkt: true) do
    Testing::MemoryAuthorizationCodeService.new(users: USERS, clients: CLIENTS, clock: CLOCK)
  end
  Kit.minitest(self, CASES)

  def test_fixture_errors_and_snapshots
    store = Testing::MemoryAuthorizationCodeService.new(users: USERS, clients: CLIENTS)
    assert_raises(ArgumentError) { Udibo::OAuth2::AuthorizationCodeService.new(lifetime_seconds: 0) }
    fields = { client: CLIENT, user: USER, expires_at: CLOCK.now, code: store.generate_code }
    context = { "amr" => ["otp"] }
    record = Udibo::OAuth2::AuthorizationCode.new(**fields, authentication_context: context)
    context["amr"].clear

    assert_equal ["otp"], record.authentication_context["amr"]
    store.save(record)

    refute_includes store.inspect, record.code.expose
    assert_raises(ArgumentError) { store.save(record) }
    assert_raises(ArgumentError) { Udibo::OAuth2::AuthorizationCode.new(**fields, user: Model.new(nil)) }
    assert_raises(ArgumentError) { Udibo::OAuth2::AuthorizationCode.new(**fields, client: Model.new("")) }
    assert_raises(ArgumentError) { Udibo::OAuth2::AuthorizationCode.new(**fields, code: "plaintext") }
  end
end
