# frozen_string_literal: true

require_relative "test_helper"
require "logger"
require "stringio"
require "pp"
require "yaml"
require "sqlite3"
require "active_support/json"

class ValuesTest < Minitest::Test
  Scope = Udibo::OAuth2::Scope
  Secret = Udibo::OAuth2::Secret

  def test_scope_vectors
    rows = SharedInputs.vector("scope").fetch("cases")

    refute_empty rows
    rows.each do |row|
      expected = row.fetch("tokens")
      if expected.nil?
        assert_raises(ArgumentError, row.fetch("name")) { Scope.parse(row.fetch("input")) }
      else
        scope = Scope.parse(row.fetch("input"))

        assert_equal expected, scope.to_a
        assert_equal expected, scope.each.to_a
        assert_equal expected.join(" "), JSON.parse(JSON.generate(scope))
        assert_equal scope, Scope.new(expected.reverse)
        assert_equal scope, scope | Scope.new
        assert_equal scope, scope & scope
        assert_equal Scope.new, scope - scope
        assert_equal scope.hash, Scope.new(expected.reverse).hash
        expected.each { |token| assert_includes scope, token }
      end
    end
  end

  def test_scope_satisfaction
    SharedInputs.spec("scope").fetch("cases").each do |row|
      granted = Scope.parse(row.fetch("granted")) if row.key?("granted")
      required = Scope.parse(row.fetch("required"))
      predicate = { "always" => ->(*) { true }, "containment" => nil }.fetch(row.fetch("predicate"))

      assert_equal row.fetch("satisfied"), Scope.satisfied?(granted: granted, required: required, &predicate)
    end
  end

  def test_immutable_scope
    token = +"read"
    scope = Scope.new([token])
    token.clear

    assert_predicate scope, :frozen?
    assert_raises(FrozenError) { scope.first.clear }
    assert_includes scope, "read"
  end

  def test_secret_output
    value = "test-credential"
    secret = Secret.new(value)
    log = StringIO.new
    Logger.new(log).info(secret)
    outputs = [secret.to_s, secret.inspect, format("%p", secret), PP.pp(secret, +""),
               JSON.generate({ "token" => secret }), log.string]
    outputs.each do |text|
      assert_includes text, "[REDACTED]"
      refute_includes text, value
    end
    assert_equal "[REDACTED]", secret.as_json
    assert_equal({ "nested" => ["[REDACTED]"] }, JSON.parse(ActiveSupport::JSON.encode({ nested: [secret] })))
    SQLite3::Database.new(":memory:") do |db|
      assert_raises(RuntimeError) { db.get_first_value("SELECT ?", [secret]) }
    end
    secret.instance_variables.each { |name| refute_includes secret.instance_variable_get(name).inspect, value }
    assert_raises(TypeError) { Marshal.dump(secret) }
    assert_raises(TypeError) { YAML.dump(secret) }
    assert_raises(ArgumentError) { Secret.new(secret.to_s) }
    assert secret.matches?(value)
    refute secret.matches?("different")
    refute secret.matches?("")
    refute secret.matches?(secret.to_s)
    refute Secret.new("").matches?("")
  end
end
