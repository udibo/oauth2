# frozen_string_literal: true

require_relative "test_helper"

class IntrospectionCacheTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Clock = Struct.new(:now, :monotonic_seconds)
  Model = Data.define(:id)

  def setup
    @clock = Clock.new(Time.at(100), 0.0)
    @calls = Queue.new
    @claims = { active: true, token_type: "Bearer", client_id: "app", exp: 105 }
    @options = { clock: @clock, introspection_endpoint: "https://example.org/check",
                 client_id: "api", client_secret: OAuth::Secret.new("example"),
                 get_client: ->(claims) { Model.new(claims.fetch("client_id")) },
                 cache_ttl_ms: 2000, transport: method(:fetch) }
  end

  def fetch(_, **)
    @calls << true
    OAuth::Response.new(status: 200, body: JSON.generate(@claims))
  end

  def reader(**)
    OAuth::IntrospectionTokenReader.new(**@options, **)
  end

  def test_configuration
    [-1, 300_001, 1.5].each { |ttl| assert_raises(ArgumentError) { reader(cache_ttl_ms: ttl) } }
    [0, 1.5, 2**53].each { |size| assert_raises(ArgumentError) { reader(cache_max_entries: size) } }
  end

  def test_injected_clocks_and_eviction
    api = reader(cache_max_entries: 1)
    first = api.get_token("first")
    second = api.get_token("first")

    refute_same first.client, second.client
    assert_predicate first.claims, :frozen?
    assert_equal 1, @calls.size
    @clock.monotonic_seconds += 2
    api.get_token("first")
    @clock.now += 2
    api.get_token("first")

    assert_equal 3, @calls.size
    api.get_token("second")
    api.get_token("first")

    assert_equal 5, @calls.size
    @clock.now += 2
    api.get_token("first")
    @clock.now += 1
    @claims = { active: false }

    2.times { assert_nil api.get_token("first") }
    assert_equal 8, @calls.size
  end

  def test_json_expansion_at_the_transport_limit
    wire = '{"active":true,"token_type":"Bearer","client_id":"app","custom":1e2}'
    transport = lambda do |_, **|
      @calls << true
      OAuth::Response.new(status: 200, body: wire)
    end
    api = reader(transport: transport, max_response_bytes: wire.bytesize)

    2.times { assert api.get_token("first") }
    assert_equal 2, @calls.size
  end

  def test_thread_can_read_while_another_waits_for_network
    started = Queue.new
    release = Queue.new
    transport = lambda do |request, **|
      if request.body == "token=waiting"
        started << true
        release.pop
      end
      fetch(request)
    end
    api = reader(transport: transport)
    api.get_token("ready")
    worker = Thread.new { api.get_token("waiting") }

    assert started.pop(timeout: 3)
    hit = Thread.new { api.get_token("ready") }

    assert hit.join(3)
    assert_equal "app", hit.value.client.id
    assert_equal 1, @calls.size
  ensure
    release << true
    worker&.join
    hit&.join
  end
end
