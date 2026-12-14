# frozen_string_literal: true

require_relative "test_helper"
require_relative "../conformance/identity_users"

class IdentityAdapterTest < Minitest::Test
  Id = Udibo::OAuth2::Identity
  Secret = Udibo::OAuth2::Secret

  def setup
    @users = IdentityUsers.new
    @password = Secret.new("a test passphrase")
    @hasher = Id::PasswordHasher.new(iterations: 2)
    @profile = { login: "sam", email: "sam@example.org" }
    @lockout = Id::Lockout.new(max_attempts: 1)
  end

  def service(**)
    Id::Service.new(users: @users, passwords: @hasher, lockout: @lockout, failed_sign_in_floor_ms: 0, **)
  end

  def test_invalid_configuration
    assert_raises(ArgumentError) { Id::Error.new("invalid_token", retry_after_ms: 1) }
    assert_raises(ArgumentError) { Id::Error.new("rate_limited", retry_after_ms: 0) }
    assert_raises(ArgumentError) { Id::MemoryLockoutStore.new(ttl_ms: 0) }
    assert_raises(ArgumentError) { Id::RateLimiter.new(window_ms: -1) }
    assert_raises(ArgumentError) { Id::Lockout.new(max_attempts: 0) }
    assert_raises(ArgumentError) { Id::MfaService.new(log_only: "false") }
    assert_raises(ArgumentError) { Id::MfaService.new(recovery_code_count: 0) }
    assert_raises(ArgumentError) { service(log_only: 1) }
    assert_raises(ArgumentError) { service(failed_sign_in_floor_ms: -1) }
    assert_raises(ArgumentError) { Id::MailService.new(users: @users, delivery: nil) }
  end

  def test_concurrent_reset_wins_over_rehash
    old = Id::PasswordHasher.new(iterations: 1).create(@password)
    user = @users.create(@profile, old)
    started = Queue.new
    resume = Queue.new
    @users.define_singleton_method(:replace_credential) do |*args, **kwargs|
      started << true
      resume.pop
      super(*args, **kwargs)
    end
    login = Thread.new { service.sign_in(identifier: "sam", password: @password) }

    assert started.pop(timeout: 3)
    replacement = @hasher.create(Secret.new("another test passphrase"))
    @users.reset_credential(user.id, replacement)
    resume.close

    assert_nil login.value
    assert_equal replacement, @users.get_credential(user.id)
  ensure
    resume&.close
    login&.join
  end

  def test_lock_between_lookup_and_reservation
    user = @users.create(@profile, @hasher.create(@password))
    lockout = @lockout
    @users.define_singleton_method(:get_credential) do |identifier|
      Thread.new { lockout.reserve_attempt(identifier) }.value
      super(identifier)
    end

    assert_nil service.sign_in(identifier: "sam", password: @password)
    assert_equal 1, lockout.status(user.id)[:failures]
  end

  def test_first_recognizer_owns_the_import
    @users.insert(@profile, nil, Secret.new("imported"))
    broken = Object.new
    def broken.recognizes?(*)
      raise IOError
    end
    owner = Object.new
    def owner.recognizes?(*) = true

    def owner.matches?(*)
      raise IOError
    end
    later = Object.new
    def later.recognizes?(*)
      raise Minitest::Assertion, "must stop at the first recognizer"
    end
    login = service(legacy_verifiers: { "broken" => broken, "owner" => owner, "later" => later })

    assert_nil login.sign_in(identifier: "sam", password: @password)
  end

  def test_import_capacity_exception_releases_reservation
    user = @users.insert(@profile, nil, Secret.new("imported"))
    verifier = Object.new
    def verifier.recognizes?(*) = true

    def verifier.matches?(*)
      raise Id::PasswordNotChecked
    end
    login = service(legacy_verifiers: { "test" => verifier })

    assert_nil login.sign_in(identifier: "sam", password: @password)
    assert_equal 0, @lockout.status(user.id)[:failures]
  end

  def test_adapter_error_survives_event_listener_failure
    @users.create(@profile, @hasher.create(@password))
    def @hasher.verify?(*)
      raise IOError
    end
    login = service(events: ->(_event) { raise ArgumentError })

    assert_raises(IOError) { login.sign_in(identifier: "sam", password: @password) }
  end
end
