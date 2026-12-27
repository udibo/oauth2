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

  def test_every_mixed_refusal_runs_the_same_derivations
    old = @hasher.create(@password)
    argon = Id::Argon2idPasswordHasher.new.create(@password)
    missing = Id::PasswordCredential.new(salt: argon.salt, digest: argon.digest, algorithm: "argon2id", iterations: 2)
    weak = Id::PasswordCredential.new(salt: old.salt, digest: old.digest, iterations: 1)
    over = Id::PasswordCredential.new(salt: old.salt, digest: old.digest, iterations: 3)
    user = @users.create(@profile, old)
    work = []
    trace = TracePoint.new(:call) do |call|
      case call.method_id
      when :hash_argon2id
        work << [:argon, 2**call.binding.local_variable_get(:m_cost)]
      when :argon2_verify
        work << [:argon, call.binding.local_variable_get(:hash)[/m=(\d+)/, 1].to_i]
      end
    end
    [true, false].each do |writer|
      mixed = Id::MixedPasswordHasher.new(write_argon2id: writer, iterations: 2)
      # TracePoint may report multiple :call events for a single keyword
      # invocation. Record the actual provider call on this reader instead.
      pb = mixed.instance_variable_get(:@pb)
      pb.define_singleton_method(:derive) do |secret, salt:, iterations: @iterations|
        work << [:pb, iterations]
        super(secret, salt: salt, iterations: iterations)
      end
      login = Id::Service.new(users: @users, passwords: mixed, failed_sign_in_floor_ms: 0)
      [nil, nil, old, argon, missing, weak, over].each_with_index do |row, index|
        @users.set_credential(user.id, row)
        work.clear
        # Other service tests may derive unrelated passwords on another thread.
        result = trace.enable(target_thread: Thread.current) do
          login.sign_in(identifier: index.zero? ? "absent" : "sam", password: Secret.new("wrong"))
        end

        assert_nil result
        counts = row.equal?(weak) ? [[:pb, 1], [:pb, 2]] : [[:pb, 2], [:pb, 1]]

        assert_equal counts + [[:argon, 19_456], [:argon, 32_768], [:argon, 65_536]], work
      end
    end
  end

  def test_supported_argon_profiles_and_limits
    forward = Id::MixedPasswordHasher.new(write_argon2id: true, iterations: 2)
    password = Secret.new("forest owl")
    salt = "00112233445566778899aabbccddeeff"
    { 19_456 => "794a6a97cb4276bbc583b3350b5e828d58b9422cf60d919f65960c202a162250",
      65_536 => "2164bd90a0b24e5c4d0aa30035d9e48fb19f49707afd8c6809ac023674b55b0e" }.each do |memory, hex|
      args = { salt: salt, digest: Secret.new([hex].pack("H*")), iterations: 2,
               algorithm: "argon2id", settings: "v=19,m=#{memory},p=1" }
      row = Id::PasswordCredential.new(**args)

      assert forward.verify?(password, row)
      assert_equal memory == 19_456, forward.needs_rehash?(row)
      refute forward.verify?(password, Id::PasswordCredential.new(**args, salt: salt.upcase))
      refute forward.verify?(password, Id::PasswordCredential.new(**args, settings: nil))
      assert_raises(ArgumentError) { Id::PasswordCredential.new(**args, digest: Secret.new("bad")) }
    end
    old = @hasher.create(password)
    args = { salt: old.salt, digest: old.digest }

    refute @hasher.verify?(password, Id::PasswordCredential.new(**args, iterations: 2, settings: "extra"))
    over = Secret.new(["88903a0c0fca9750226f54d8a9e1e208f09d50f8616f415ebaa7ca9c670c40fd"].pack("H*"))

    refute @hasher.verify?(password, Id::PasswordCredential.new(salt: salt, digest: over, iterations: 10_000_001))
    assert_raises(ArgumentError) { Id::MixedPasswordHasher.new(iterations: 10_000_001) }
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
