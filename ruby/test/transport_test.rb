# frozen_string_literal: true

require_relative "test_helper"

class TransportTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Client = OAuth::NetHttpTransport

  def test_safety
    request = OAuth::Request.new(method: "GET", url: "http://127.1/")
    assert_raises(ArgumentError) { Client.new(max_concurrency: 0) }
    assert_raises(ArgumentError) { Client.new(allow_private_network: "false") }
    assert_raises(ArgumentError) { Client.new.call(request, timeout: 0) }
    assert_raises(ArgumentError) { Client.new.call(request, max_bytes: 0) }
    client = Client.new(max_concurrency: 1)
    2.times do
      error = assert_raises(OAuth::PrivateNetworkRefusedError) { client.call(request) }
      assert_equal "address refused", error.message
    end
  end

  def test_socket
    serve do |client, request|
      response = client.call(request)

      assert_equal 302, response.status
      assert_equal ["a=1", "b=2"], response.values("set-cookie")
      assert_equal "hello", response.body
    end
    serve { |client, request| assert_raises(OAuth::ResponseTooLarge) { client.call(request, max_bytes: 4) } }
  end

  def test_deadline
    serve(delay: 0.15) do |client, request|
      assert_raises(OAuth::TransportTimeout) { client.call(request, timeout: 0.05) }
    end
  end

  private

  def serve(delay: 0)
    server = TCPServer.new("127.0.0.1", 0)
    worker = Thread.new do
      socket = server.accept
      socket.gets("\r\n\r\n")
      sleep delay
      socket.write("HTTP/1.1 302 Found\r\nLocation: /else\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n" \
                   "Content-Length: 5\r\n\r\nhello")
    ensure
      socket&.close
    end
    request = OAuth::Request.new(method: "GET", url: "http://127.0.0.1:#{server.addr[1]}/", headers: [%w[X-Test value]])
    yield Client.new(allow_private_network: true), request
  ensure
    worker&.kill&.join
    server&.close
  end
end
