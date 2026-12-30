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

  # Answers key requests at once until held, then only when released.
  class HeldKeys
    attr_reader :calls, :entered

    def initialize(keys)
      @keys = keys
      @calls = Queue.new
      @entered = Queue.new
      @release = Queue.new
      @held = false
    end

    def hold(keys: @keys, status: 200)
      @keys = keys
      @status = status
      @held = true
    end

    def release = @release.close

    def call(request, **)
      @calls << request.url
      if @held
        @entered << true
        @release.pop
      end
      OAuth::Response.new(status: @status || 200, body: JSON.generate(keys: @keys))
    end
  end

  def held_reader
    transport = HeldKeys.new(@keys)
    reader = OAuth::JwksTokenReader.new(**@options, jwks_uri: @url, transport: transport)

    assert reader.get_token(@jwt)
    yield reader, transport
  ensure
    transport.release
  end

  def read(reader, token = @jwt)
    Thread.new { reader.get_token(token) }.tap { |thread| thread.report_on_exception = false }
  end

  def finished(thread)
    assert thread.join(5), "the caller is still waiting for the key set"
    thread.value
  end

  def waiting(thread)
    1000.times { thread.stop? ? break : sleep(0.005) }

    assert_predicate thread, :stop?
    assert_predicate thread, :alive?
    thread
  end

  def unknown_kid
    header, *rest = @jwt.split(".")
    renamed = JSON.parse(header.unpack1("m")).merge("kid" => "forged")
    [[JSON.generate(renamed)].pack("m0").tr("+/", "-_").delete("="), *rest].join(".")
  end

  def test_cached_keys_serve_while_one_caller_refreshes_them
    held_reader do |reader, transport|
      transport.hold(keys: @keys.reject { |key| key["kid"] == JSON.parse(@jwt.split(".").first.unpack1("m"))["kid"] })
      @clock.advance(milliseconds: 601_000)
      refresher = read(reader)
      transport.entered.pop

      5.times { assert finished(read(reader)) }
      forged = waiting(read(reader, unknown_kid))
      transport.release

      assert_nil finished(refresher)
      assert_nil finished(forged)
      assert_nil reader.get_token(@jwt)
      assert_equal 2, transport.calls.size
    end
  end

  def test_only_the_token_with_an_unknown_kid_waits_for_its_refetch
    held_reader do |reader, transport|
      transport.hold
      @clock.advance(milliseconds: 31_000)
      forged = read(reader, unknown_kid)
      transport.entered.pop

      assert finished(read(reader))
      @clock.advance(milliseconds: 600_000)

      assert finished(read(reader))
      assert_predicate waiting(forged), :alive?
      transport.release

      assert_nil finished(forged)
      assert_equal 2, transport.calls.size
    end
  end

  def test_keys_that_pass_the_stale_limit_during_anothers_refresh_are_not_served
    @options = @options.merge(cache_max_age_seconds: 60, max_stale_seconds: 120)
    held_reader do |reader, transport|
      transport.hold(status: 503)
      @clock.advance(milliseconds: 120_000)
      refresher = read(reader)
      transport.entered.pop

      assert finished(read(reader))
      @clock.advance(milliseconds: 1000)
      waiter = waiting(read(reader))
      transport.release

      [refresher, waiter].each do |refused|
        assert_equal "temporarily_unavailable", assert_raises(OAuth::Error) { finished(refused) }.code
      end
      assert_equal 2, transport.calls.size
    end
  end

  def test_a_caller_killed_during_its_refresh_leaves_the_reader_usable
    held_reader do |reader, transport|
      transport.hold
      @clock.advance(milliseconds: 601_000)
      refresher = read(reader)
      transport.entered.pop
      refresher.kill.join

      assert finished(read(reader))
      transport.release
      @clock.advance(milliseconds: 31_000)

      assert finished(read(reader))
      assert_equal 3, transport.calls.size
    end
  end

  class Interruption < Exception # rubocop:disable Lint/InheritException
  end

  # Interrupts its caller right after taking the lock, or right before giving it back.
  class InterruptingMutex < Mutex
    def initialize(point)
      super()
      @point = point
    end

    def try_lock
      super.tap { |held| interrupt(:locked) if held }
    end

    def unlock
      interrupt(:unlocking)
      super
    end

    private

    def interrupt(point)
      return unless @point == point

      @point = nil
      Thread.current.raise(Interruption)
    end
  end

  def interrupt_refresh(point)
    transport = HeldKeys.new(@keys)
    reader = OAuth::JwksTokenReader.new(**@options, jwks_uri: @url, transport: transport)

    assert reader.get_token(@jwt)
    refresh = InterruptingMutex.new(point)
    reader.instance_variable_set(:@refresh, refresh)
    @clock.advance(milliseconds: 601_000)
    assert_raises(Interruption) { reader.get_token(@jwt) }

    refute_predicate refresh, :locked?
    @clock.advance(milliseconds: 601_000)

    assert finished(read(reader))
    transport.calls.size
  end

  def test_a_caller_interrupted_as_it_takes_the_refresh_gives_it_back
    assert_equal 2, interrupt_refresh(:locked)
  end

  def test_a_caller_interrupted_as_it_ends_its_refresh_gives_it_back
    assert_equal 3, interrupt_refresh(:unlocking)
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
