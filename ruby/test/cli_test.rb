# frozen_string_literal: true

require_relative "test_helper"
require "udibo/oauth2/cli"
require "stringio"
require "tmpdir"

class CliTest < Minitest::Test
  OAuth = Udibo::OAuth2

  def invoke(*args, status: 0)
    out = StringIO.new
    err = StringIO.new
    clock = OAuth::Testing::ManualClock.new(now: Time.at(0))
    command = OAuth::CLI.new(output: out, error: err, clock: clock)

    assert_equal status, command.run(args)
    assert_empty out.string if status != 0
    [out.string, err.string]
  end

  def assert_private_match(actual, expected)
    matched = actual == expected

    assert matched, "private values differ"
  end

  def test_help_and_errors
    assert_includes invoke("--version").first, File.read("VERSION").strip
    assert_includes invoke("--help").first, "Usage"
    %w[rotate keygen].each { |name| assert_includes invoke("oidc", name, "-h").first, name }
    [[], %w[other], %w[keygen --alg], %w[keygen --alg bad], %w[keygen --alg=a --alg=b],
     %w[rotate --stdout=1], %w[rotate --token-lifetime 01], %w[rotate --token-lifetime 315360001],
     %w[rotate --token-lifetime 1 --keys filename]].each { |args| invoke(*args, status: 1) }

    refute_includes invoke("keygen", '{"d":"sensitive"}', status: 1).last, "sensitive"
  end

  def test_key_configuration
    key = OAuth::SigningKey.generate
    duplicate = OAuth::SigningKey.generate
    provider = OAuth::RotatingSigningKeyProvider

    assert_raises(ArgumentError) { provider.new(current: []) }
    assert_raises(ArgumentError) { provider.new(current: [key, duplicate]) }
    assert_raises(ArgumentError) { provider.load(OAuth::Secret.new("{")) }
    assert_raises(ArgumentError) { provider.load(OAuth::Secret.new('{"current":null}')) }
    overlap = JSON.parse(duplicate.private_jwk.expose).merge("kid" => key.public_jwk.fetch("kid"))
    conflict = OAuth::SigningKey.new(OAuth::Secret.new(JSON.generate(overlap)))

    assert_raises(ArgumentError) { provider.new(current: [key], previous: [conflict]) }
    snapshot = provider.new(current: [key], previous: [key])

    assert_raises(KeyError) { snapshot.signing_key("RS256") }
    assert_same key, snapshot.signing_key
    assert_equal [key.public_jwk], snapshot.public_jwks.fetch("keys")
    assert_predicate snapshot.public_jwks.fetch("keys"), :frozen?
  end

  def test_atomic_rotation
    Dir.mktmpdir do |dir|
      path = File.join(dir, "current")
      key, guidance = invoke("oidc", "keygen")
      first = JSON.parse(key)

      assert_equal "ES256", first.fetch("alg")
      leaked = guidance.include?(first.fetch("d"))

      refute leaked
      File.write(path, key)
      File.chmod(0o644, path)
      args = ["rotate", "--keys", path, "--token-lifetime=60"]
      output, notice = invoke(*args, "--out", path)

      assert_empty output
      assert_includes notice, "0600"
      assert_includes notice, "1970-01-01T00:06:00.000Z"
      assert_equal 0o600, File.stat(path).mode & 0o777
      set = JSON.parse(File.read(path))

      assert_private_match set.fetch("previous"), [first]
      refute_equal set.fetch("current").first.fetch("kid"), first.fetch("kid")
      second = JSON.parse(invoke(*args, "--stdout").first)

      assert_private_match second.fetch("previous"), set.fetch("current") + [first]

      alternate = JSON.parse(invoke("keygen", "--alg=RS256").first)
      File.write(path, JSON.generate([first, alternate]))
      target = File.join(dir, "new")
      invoke(*args, "--out", target, "--alg", "RS256")
      changed = JSON.parse(File.read(target))
      provider = OAuth::RotatingSigningKeyProvider.load(OAuth::Secret.new(File.read(target)))

      assert_equal %w[ES256 RS256], provider.signing_algorithms
      assert_equal changed.fetch("current").last.fetch("kid"), provider.signing_key("RS256").public_jwk.fetch("kid")
      assert_equal 3, provider.public_jwks.fetch("keys").size
      refute(provider.public_jwks.fetch("keys").any? { |key| key.key?("d") })

      assert_private_match changed.fetch("current").first, first
      assert_private_match changed.fetch("previous"), [alternate]
      assert_equal 0o600, File.stat(target).mode & 0o777
    end
  end

  def test_file_refusals
    Dir.mktmpdir do |dir|
      path = File.join(dir, "keys")
      link = File.join(dir, "link")
      File.symlink(path, link)
      fifo = File.join(dir, "pipe")
      File.mkfifo(fifo)
      key = invoke("keygen").first
      File.write(path, key)
      args = ["rotate", "--keys", path, "--token-lifetime", "60"]
      [link, fifo, dir].each { |out| invoke(*args, "--out", out, status: 1) }
      invoke(*args, "--alg=RS256", "--stdout", status: 1)
      invoke("rotate", "--keys", dir, "--token-lifetime=1", "--stdout", status: 1)

      assert_private_match File.read(path), key
      ["\xff".b, "[]", "x" * 1_048_577, '{"current":[]}', '{"d":"sensitive"}', '{"current":{},"previous":{}}'].each do |v|
        File.binwrite(path, v)

        refute_includes invoke(*args, "--out", path, status: 1).last, "sensitive"
        assert_private_match File.binread(path), v
      end
    end
  end
end
