# frozen_string_literal: true

require_relative "test_helper"

class ServicesTest < Minitest::Test
  Model = Data.define(:id)
  Testing = Udibo::OAuth2::Testing
  Kit = Testing::Contracts
  Secret = Udibo::OAuth2::Secret

  def self.users
    service = Testing::MemoryUserService.new
    service.add(Model.new("owner"), username: "login", password: Secret.new("pass"))
    service
  end

  USERS = Kit.user_service { users }
  CLIENTS = Kit.client_service do
    service = Testing::MemoryClientService.new(users: users)
    service.add(Model.new("public"))
    service.add(Model.new("private"), secret: Secret.new("pass"), owner_user_id: "owner")
    service
  end
  Kit.minitest(self, USERS.merge(CLIENTS))

  def test_adapters
    require "rspec/core"
    group = RSpec.describe("Service contracts")
    Kit.rspec(group, USERS.merge(CLIENTS))

    assert_equal 16, group.examples.length
    assert group.run
  end

  def test_invalid_fixtures
    users = self.class.users
    clients = Testing::MemoryClientService.new
    model = Model.new("owner")
    assert_raises(ArgumentError) { users.add(model) }
    assert_raises(ArgumentError) { users.add(Model.new(nil)) }
    assert_raises(ArgumentError) { users.add(model, username: "login") }
    assert_raises(ArgumentError) { users.add(model, username: "login", password: Secret.new("")) }
    assert_nil users.get_authenticated("login", "[REDACTED]")
    assert_nil clients.get_authenticated("unknown")
    assert_raises(ArgumentError) { clients.add(Model.new("")) }
    assert_raises(ArgumentError) { clients.add(model, secret: Secret.new("")) }
    clients.add(model)
    assert_raises(ArgumentError) { clients.add(model) }
  end
end
