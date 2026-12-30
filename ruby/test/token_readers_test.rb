# frozen_string_literal: true

require_relative "test_helper"

class TokenReadersTest < Minitest::Test
  OAuth = Udibo::OAuth2
  DATA = SharedInputs.vector("jws")
  Model = Data.define(:id)

  def setup
    @clock = OAuth::Testing::ManualClock.new(now: Time.at(DATA.fetch("now")))
    @issuer = DATA.fetch("issuer")
    @options = { issuer: @issuer, audience: DATA.fetch("audience"), clock: @clock, clock_skew_seconds: 0,
                 get_client: ->(row) { Model.new(row.fetch("client_id")) },
                 get_user: ->(row) { Model.new(row.fetch("sub")) } }
    @keys = DATA.fetch("keys").values.map { |row| row.except(*%w[d p q dp dq qi]) }
    @url = "#{@issuer}/jwks"
    @jwt = DATA.fetch("verify").find { |row| row["accepted"] }.fetch("token")
  end

  def reply(body)
    OAuth::Response.new(status: 200, body: JSON.generate(body))
  end

  def test_jws_vectors_through_reader
    transport = ->(_, **) { reply(keys: @keys) }
    reader = OAuth::JwksTokenReader.new(**@options, jwks_uri: @url, transport: transport)
    DATA.fetch("verify").each do |row|
      token = reader.get_token(row.fetch("token"))

      assert_equal row.fetch("accepted"), !token.nil?, row.fetch("name")
    end
  end

  def test_discovery_and_rotation_coalesce_threads
    calls = Queue.new
    transport = lambda do |request, **|
      calls << request.url
      if request.url == @url
        reply(keys: @keys)
      elsif request.url.end_with?("/openid-configuration")
        reply(issuer: @issuer, jwks_uri: @url)
      else
        OAuth::Response.new(status: 404)
      end
    end
    reader = OAuth::JwksTokenReader.new(**@options, transport: transport)
    workers = Array.new(6) { Thread.new { reader.get_token(@jwt) } }

    workers.each { |thread| assert_predicate thread.value.claims, :frozen? }

    assert_equal 3, calls.size
    @clock.advance(milliseconds: 601_000)

    assert reader.get_token(@jwt)
    assert_equal 6, calls.size
  end

  def test_unavailable_transport_uses_only_bounded_cache
    offline = false
    transport = lambda do |_, **|
      raise IOError if offline

      reply(keys: @keys)
    end
    reader = OAuth::JwksTokenReader.new(**@options, transport: transport, jwks_uri: @url,
                                                    cache_max_age_seconds: 1, max_stale_seconds: 3,
                                                    min_fetch_interval_seconds: 2)
    reader.get_token(@jwt)
    offline = true
    @clock.advance(milliseconds: 2001)
    reader.get_token(@jwt)
    @clock.advance(milliseconds: 1100)
    assert_raises(OAuth::Error) { reader.get_token(@jwt) }
    @clock.advance(milliseconds: 3000)
    assert_raises(OAuth::Error) { reader.get_token(@jwt) }
  end

  def test_configuration
    reader = OAuth::JwksTokenReader

    [{ issuer: "http://issuer.example" }, { issuer: "bad url" }, { timeout_seconds: 0 }, { clock_skew_seconds: -1 },
     { algorithms: ["none"] }, { types: "jwt" }, { audience: [] }].each do |options|
      assert_raises(ArgumentError) { reader.new(**@options, **options) }
    end
    assert_raises(ArgumentError) { OAuth::CombinedTokenReader.new(jwt: nil, introspection: nil, jwt_types: []) }
  end

  def test_an_empty_scope_is_not_replaced_by_scp
    reader = OAuth::JwksTokenReader.new(**@options, jwks_uri: @url, transport: ->(_, **) { reply(keys: @keys) })
    [{ "scope" => "", "scp" => ["admin"] }, { "scp" => [] }, { "scp" => "" }].each do |granted|
      token = reader.send(:build, @jwt, granted.merge("client_id" => "app", "sub" => "alex"), jwt: true)

      assert_equal OAuth::Scope.new, token.scope, granted
    end
  end

  def test_introspection_transport_and_model_mapping
    params = { "active" => true, "token_type" => "DPoP", "client_id" => "app", "sub" => "alex",
               "cnf" => { "jkt" => "thumbprint" }, "act" => { "sub" => "admin", "client_id" => "service" },
               "scope" => "notes:read" }
    outgoing = []
    transport = lambda do |request, **|
      outgoing << request
      reply(params)
    end
    opaque = OAuth::IntrospectionTokenReader.new(**@options.slice(:get_user, :get_client),
      introspection_endpoint: "#{@issuer}/introspect", client_id: "api", client_secret: OAuth::Secret.new("secret"),
      transport: transport)
    local = OAuth::JwksTokenReader.new(**@options, transport: ->(_, **) { reply(keys: @keys) }, jwks_uri: @url)
    combined = OAuth::CombinedTokenReader.new(introspection: opaque, jwt: local)

    assert combined.get_token(@jwt)
    assert_empty outgoing
    token = combined.get_token("opaque")

    assert_equal "alex", token.user.id
    assert_equal "app", token.client.id
    assert_equal "admin", token.actor.fetch("sub")
    assert_equal "thumbprint", token.confirmation.fetch("jkt")
    assert_equal "notes:read", token.scope.to_s
    assert_equal "POST", outgoing.fetch(0).method
    params["scope"] = ""

    assert_empty opaque.get_token("opaque").scope.to_a
    params["scope"] = "invalid  spacing"

    assert_nil opaque.get_token("opaque")
  end

  def test_transport_failure_mapping
    [OAuth::Response.new(status: 503), OAuth::Response.new(status: 200, body: "{"),
     OAuth::Response.new(status: 200, body: "{}")].each do |result|
      transport = ->(_, **) { result }
      reader = OAuth::JwksTokenReader.new(**@options, transport: transport, jwks_uri: @url)
      assert_raises(OAuth::Error) { reader.get_token(@jwt) }
    end
    reader = OAuth::JwksTokenReader.new(**@options, transport: ->(_, **) { reply(issuer: "other") })
    assert_raises(OAuth::Error) { reader.get_token(@jwt) }
  end
end
