# frozen_string_literal: true

require_relative "test_helper"

class PermissionsTest < Minitest::Test
  OAuth = Udibo::OAuth2
  OPTIONS = { endpoint: "https://tenant.example/api/check", access_token: OAuth::Secret.new("credential"),
              permissions: "write" }.freeze

  def test_check_answer
    rules = SharedInputs.spec("check").fetch("rules").map { |rule| rule.fetch("id") }
    cases = SharedInputs.vector("check-answer").fetch("cases")

    assert_equal rules.sort, cases.map { |row| row.fetch("rule") }.uniq.sort
    cases.each do |row|
      transport = lambda do |request, **|
        assert_equal "POST", request.method
        assert_equal "Bearer credential", request.header("authorization")
        assert_equal row.slice("permissions", "resource").compact, JSON.parse(request.body)
        OAuth::Response.new(status: 200, body: JSON.generate(row.fetch("answer")))
      end
      check = lambda do
        OAuth.check_permissions(**OPTIONS, permissions: row.fetch("permissions"),
                                           resource: row.fetch("resource"), transport: transport)
      end
      if row.fetch("accepted")
        assert_equal row.fetch("result"), check.call, row.fetch("name")
      else
        error = assert_raises(OAuth::Error, row.fetch("name"), &check)
        assert_predicate error, :upstream?
        assert_equal "server_error", error.code
      end
    end
  end

  def test_check_refusal
    transport = lambda do |*|
      OAuth::Response.new(status: 429, headers: [["Retry-After", "12"]], body: '{"error":"rate_limited"}')
    end
    error = assert_raises(OAuth::Error) { OAuth.check_permissions(**OPTIONS, transport: transport) }
    assert_equal 429, error.upstream_status
    assert_equal "rate_limited", error.upstream_code
    assert_equal 12, error.retry_after_seconds
  end

  def test_check_refusal_with_ambiguous_delay
    transport = lambda do |*|
      OAuth::Response.new(status: 503, headers: [["Retry-After", "2"], ["Retry-After", "3"]], body: "bad")
    end
    error = assert_raises(OAuth::Error) { OAuth.check_permissions(**OPTIONS, transport: transport) }
    assert_equal 503, error.upstream_status
    assert_nil error.upstream_code
    assert_nil error.retry_after_seconds
  end

  def test_configuration
    [{ endpoint: "http://example.org" }, { endpoint: "bad endpoint" }, { resource: { id: "1" } },
     { permissions: [:write] }, { access_token: OAuth::Secret.new("") }].each do |invalid|
      assert_raises(ArgumentError) { OAuth.check_permissions(**OPTIONS, **invalid) }
    end
  end

  def test_ruby_transport_failures
    [->(*) { raise IOError }, ->(*) { OAuth::Response.new(status: 503) },
     ->(*) { OAuth::Response.new(status: 302) }, ->(*) { OAuth::Response.new(status: 200, body: "\xff".b) },
     ->(*) { OAuth::Response.new(status: 200, body: '{"subject":"a","subject":"b","results":{"write":true}}') }]
      .each_with_index do |transport, index|
      error = assert_raises(OAuth::Error) { OAuth.check_permissions(**OPTIONS, transport: transport) }
      assert_predicate error, :upstream?
      assert_equal(index < 2 ? "temporarily_unavailable" : "server_error", error.code)
    end
  end
end
