# frozen_string_literal: true

require_relative "test_helper"

class IdentityCryptoTest < Minitest::Test
  Secret = Udibo::OAuth2::Secret
  Identity = Udibo::OAuth2::Identity

  def test_native_password_vectors
    reader = Identity::MixedPasswordHasher.new
    SharedInputs.vector("password-credentials").fetch("cases").each do |row|
      stored = row.fetch("credential")
      params = stored.fetch("params")
      credential = Identity::PasswordCredential.new(
        salt: stored.fetch("salt"), digest: Secret.new([stored.fetch("hash")].pack("H*")),
        iterations: params.fetch("iterations"), algorithm: params.fetch("algorithm"), settings: params["settings"]
      )

      password = Secret.new(row.fetch("password"))

      assert reader.verify?(password, credential), "credential from #{row.fetch('writer')}"
    end
  end

  def test_native_password_migration
    password = Secret.new("example owl")
    reader = Identity::MixedPasswordHasher.new
    forward = Identity::MixedPasswordHasher.new(write_argon2id: true)
    reverse = Identity::MixedPasswordHasher.new(migrate_from_argon2id: true)
    original = reader.create(password)

    assert forward.verify?(password, original)
    assert forward.needs_rehash?(original)
    argon = forward.create(password)

    refute reader.verify?(Secret.new("wrong"), argon)
    assert reader.verify?(password, argon)
    refute reader.needs_rehash?(argon)
    refute forward.needs_rehash?(argon)
    assert reverse.needs_rehash?(argon)
    assert Identity::PasswordHasher.new.verify?(password, reverse.create(password))
    malformed = Identity::PasswordCredential.new(salt: argon.salt, digest: argon.digest, algorithm: "argon2id",
                                                 iterations: 2, settings: "v=19,m=99999999,p=1")

    refute reader.verify?(password, malformed)
  end

  def test_password_value_and_parameter_errors
    assert_raises(ArgumentError) { Identity::PasswordHasher.new(iterations: 0) }
    assert_raises(ArgumentError) { Identity::PasswordCredential.new(salt: "", digest: Secret.new("")) }
    assert_raises(ArgumentError) { Identity::LegacyVerifier.new(:unknown) }
    hasher = Identity::PasswordHasher.new(iterations: 10)
    password = Secret.new("example")
    credential = hasher.create(password)
    copy = Identity::PasswordCredential.new(salt: credential.salt, digest: Secret.new(credential.digest.expose),
                                            iterations: 10)

    assert_equal credential, copy
    assert hasher.verify?(password, copy)
    refute hasher.needs_rehash?(copy)
    assert_raises(ArgumentError) { hasher.create(Secret.new("")) }
  end

  def test_lower_cost_verification_uses_the_current_work_budget
    calls = []
    hasher = Identity::PasswordHasher.new(iterations: 10)
    hasher.define_singleton_method(:derive) do |_password, salt:, iterations:|
      calls << [salt, iterations]
      Secret.new("x" * 32)
    end
    credential = Identity::PasswordCredential.new(salt: "stored", digest: Secret.new("x" * 32), iterations: 2)

    assert hasher.verify?(Secret.new("example"), credential)
    assert_equal [2, 9], calls.map(&:last)
  end

  def test_verifier_capacity
    verifier = Identity::LegacyVerifier.new(:pbkdf2, max_concurrent: 1)
    slots = verifier.instance_variable_get(:@slots)
    slots.push(true)
    password = Secret.new("sample")
    stored = Secret.new("invalid")
    assert_raises(Identity::PasswordNotChecked) { verifier.matches?(password, stored) }
    slots.pop

    refute verifier.matches?(password, stored)
    assert_empty slots
  end

  def test_legacy_encoding_adapters
    verifier = Identity::LegacyVerifier.new(:pbkdf2)
    password = Secret.new("example")
    salt = "example-salt"
    bytes = Identity::PasswordHasher.new(iterations: 10).derive(password, salt: salt).expose
    encoded = [bytes].pack("m0")
    salt64 = [salt].pack("m0").delete("=")
    digest = encoded.delete("=")
    django = "pbkdf2_sha256$10$#{salt}$#{encoded}"
    passlib = "$pbkdf2-sha256$10$#{salt64}$#{digest}".tr("+", ".")
    phc = "$pbkdf2-sha256$i=10$#{salt64}$#{digest}"

    [django, passlib, phc].each { |text| assert verifier.matches?(password, Secret.new(text)) }
    refute verifier.matches?(password, Secret.new(phc.sub("i=10", "i=999999999")))
  end

  def test_totp_configuration
    totp = Identity::Totp
    assert_raises(ArgumentError) { totp.new(period_seconds: 0) }
    assert_raises(ArgumentError) { totp.new(algorithm: "unknown") }
    assert_raises(ArgumentError) { totp.new(digits: 0) }
    assert_raises(ArgumentError) { totp.decode(Secret.new("!")) }
    secret = totp.generate
    uri = totp.new.provision(secret, issuer: "A / B", account_name: "example@example.com")

    assert_instance_of Secret, uri
    refute_includes uri.inspect, secret.expose
  end

  def test_pbkdf2
    hasher = Identity::PasswordHasher.new
    SharedInputs.vector("pbkdf2").fetch("cases").each do |row|
      actual = hasher.derive(Secret.new(row.fetch("password")), salt: row.fetch("salt"), iterations: row.fetch("iterations"))

      assert_equal row.fetch("hash"), actual.expose.unpack1("H*")
    end
  end

  def test_phc
    binary = %w[salt hash]
    SharedInputs.vector("phc").fetch("cases").each do |row|
      actual = Identity::LegacyVerifier.parse_phc(row.fetch("input"))
      unless row["result"]
        assert_nil actual, row["name"]
        next
      end
      binary.each { |key| actual["#{key}_hex"] = actual.delete(key).unpack1("H*") if actual.key?(key) }

      assert_equal row.fetch("result"), actual, row["name"]
    end
  end

  def test_imports
    data = SharedInputs.vector("legacy-password-hashes")
    data.except("description").each do |format, rows|
      verifier = Identity::LegacyVerifier.new(format.to_sym)
      rows.each do |row|
        hash = Secret.new(row.fetch("hash"))
        selected = Identity::LegacyVerifier.find({ format => verifier }, hash)
        match = !selected.nil? && verifier.matches?(Secret.new(row.fetch("password")), hash)

        assert_equal row.fetch("matches"), match, row["name"]
      end
    end
  end

  def test_totp
    SharedInputs.vector("totp").fetch("cases").each do |row|
      totp = Identity::Totp.new(**row.slice("algorithm", "digits", "period_seconds").transform_keys(&:to_sym))
      key = if row["secret_hex"]
              Identity::Totp.encode(Secret.new([row["secret_hex"]].pack("H*")))
            else
              Secret.new(row.fetch("secret_base32"))
            end
      at = Time.at(row.fetch("time"))
      code = totp.code(key, at: at)

      assert_equal row.fetch("code"), code.expose
      assert_equal at.to_i / row.fetch("period_seconds"), totp.verify(key, code, at: at)
    end
  end

  def test_recovery
    data = SharedInputs.vector("recovery-codes")
    codes = Identity::RecoveryCodes
    data.fetch("cases").each do |row|
      code = Secret.new(row["input"])

      assert_equal row["normalized"], codes.normalize(code).expose
      assert_equal row["hash"], codes.digest(code).expose
      assert_equal 0, codes.verify(code, [Secret.new(row["hash"])])
    end
    codes.generate.each do |code|
      assert_match Regexp.new(data["format"]), code.expose
      assert_equal data["normalized_length"], codes.normalize(code).expose.size
    end
  end
end
