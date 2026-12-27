# frozen_string_literal: true

require_relative "test_helper"
require "delegate"

class AuthRequestStorageTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Kit = OAuth::Testing::Contracts
  # Independent Ruby handles over one process-local backend.
  OPEN = lambda do |store, &block|
    handle = SimpleDelegator.new(store)
    block.call(handle)
  ensure
    handle.__setobj__(nil)
  end
  Kit.minitest(self, Kit.auth_request_storage(open_handle: OPEN) { OAuth::MemoryAuthRequestStorage.new })

  def test_isolated_handles_fail_durability
    isolated = ->(_, &block) { block.call(OAuth::MemoryAuthRequestStorage.new) }
    cases = Kit.auth_request_storage(open_handle: isolated) { OAuth::MemoryAuthRequestStorage.new }
    cases.each { |id, check| assert_raises(RuntimeError, &check) if id.include?("independent-handles/") }
  end

  def test_default_capacity_keeps_a_thousand_live_requests_then_evicts_the_oldest
    clock = OAuth::Testing::ManualClock.new(now: Time.at(600))
    store = OAuth::MemoryAuthRequestStorage.new(clock: clock)
    states = Array.new(1_001) { |i| OAuth::Secret.new("state-#{i}") }
    record = { created_at: clock.now, code_verifier: OAuth::Secret.new("v" * 43) }
    states.first(1_000).each { |state| store.set(state, record) }

    assert(states.first(1_000).all? { |state| store.get(state) })
    store.set(states.last, record)

    assert_nil store.take(states.first)
    assert(states.drop(1).all? { |state| store.take(state) })
    assert_nil store.take(states.last)
  end

  def test_expired_input_cannot_displace_a_live_record
    clock = OAuth::Testing::ManualClock.new(now: Time.at(600))
    store = OAuth::MemoryAuthRequestStorage.new(limit: 1, clock: clock)
    key = OAuth::Secret.new("live")
    store.set(key, { created_at: clock.now })
    store.set(OAuth::Secret.new("old"), { created_at: Time.at(0) })

    assert store.take(key)
  end

  def test_expired_entries_go_before_older_writes
    clock = OAuth::Testing::ManualClock.new(now: Time.at(600))
    store = OAuth::MemoryAuthRequestStorage.new(limit: 2, clock: clock)
    keys = %w[first expired last].map { |name| OAuth::Secret.new(name) }
    keys.zip([600, 0, 600]).each { |key, at| store.set(key, { created_at: Time.at(at) }) }

    assert store.take(keys.first)
    assert_nil store.take(keys[1])
  end

  def test_limit_and_empty_state
    assert_raises(ArgumentError) { OAuth::MemoryAuthRequestStorage.new(limit: 0) }
    store = OAuth::MemoryAuthRequestStorage.new(limit: 1)
    assert_raises(ArgumentError) { store.take(OAuth::Secret.new("")) }
    a = OAuth::Secret.new("a")
    b = OAuth::Secret.new("b")
    store.set(a, {})
    store.set(b, {})

    assert_nil store.get(a)
    assert_predicate store.get(b), :frozen?
  end

  def test_ruby_presence_representations
    fields = SharedInputs.spec("presence").fetch("fields")

    assert_equal(%w[auth-request-max-age passkey-assertion-user-handle], fields.map { |row| row.fetch("name") })
    states = %w[absent null value]
    fields.each do |field|
      states.each { |key| refute_empty field.fetch(key) }
      case field.fetch("name")
      when "auth-request-max-age"
        storage = OAuth::MemoryAuthRequestStorage.new
        key = OAuth::Secret.new("state")
        [OAuth::ABSENT, nil, 0].each do |age|
          storage.set(key, age.equal?(OAuth::ABSENT) ? {} : { max_age: age })

          actual = storage.take(key).fetch(:max_age, OAuth::ABSENT)
          age.nil? ? assert_nil(actual) : assert_same(age, actual)
        end
      when "passkey-assertion-user-handle"
        verifier = OAuth::Identity.const_get(:WebAuthn).new("test", [], [], "required", [])
        verifier.send(:check_handle, {}, "u")
        verifier.send(:check_handle, { "userHandle" => OAuth::Crypto.base64url("u") }, "u")
        assert_raises(ArgumentError) { verifier.send(:check_handle, { "userHandle" => nil }, "u") }
        assert_raises(ArgumentError) { verifier.send(:check_handle, { "userHandle" => "dg" }, "u") }
      end
    end
  end
end
