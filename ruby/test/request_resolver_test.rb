# frozen_string_literal: true

require_relative "test_helper"

class RequestResolverTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Server = OAuth::AuthorizationServer

  def test_per_request_context_under_concurrency
    servers = Array.new(4) do |i|
      OAuth::Testing::MemoryAuthorizationServer.new(issuer: "https://issuer#{i}.example").server
    end
    calls = Queue.new
    handler = Server.resolve do |request|
      calls << request
      servers.fetch(request.extensions.fetch("index"))
    end
    threads = servers.each_with_index.map do |server, index|
      Thread.new do
        request = OAuth::Request.new(method: "GET", url: server.endpoints.fetch("metadata"),
                                     extensions: { "index" => index })
        JSON.parse(handler.call(request).body).fetch("issuer")
      end
    end

    assert_equal servers.each_index.map { |i| "https://issuer#{i}.example" }, threads.map(&:value)
    assert_equal threads.size, calls.size
  end

  def test_configuration_and_block_failures
    request = OAuth::Request.new(method: "GET", url: "https://issuer.example/data")
    assert_raises(ArgumentError) { Server.resolve }
    assert_raises(ArgumentError) { Server.resolve(issuer: "https://issuer.example") { nil } }
    assert_equal 500, Server.resolve { nil }.call(request).status
    handler = Server.resolve { raise IOError }
    error = assert_raises(OAuth::Error) { handler.authenticate_client(request) }
    assert_instance_of IOError, error.cause
    assert_equal 500, handler.protect(request) { flunk }.status
    assert_equal 404, Server.resolve { raise OAuth::Error.new(code: "not_found") }.call(request).status
    server = OAuth::Testing::MemoryAuthorizationServer.new.server

    assert_equal 401, Server.resolve { server }.protect(request) { flunk }.status
    oversized = OAuth::Request.new(method: "POST", url: request.url, body: "x" * 1_048_577)

    assert_equal 413, Server.resolve { flunk }.call(oversized).status
  end
end
