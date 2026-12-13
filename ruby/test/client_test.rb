# frozen_string_literal: true

require_relative "test_helper"

class ClientTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Client = OAuth::DirectClient
  OPTIONS = { issuer: "https://issuer.example", client_id: "app", redirect_uri: "https://app.example/cb?version=1",
              endpoints: { "authorization" => "https://issuer.example/authorize",
                           "token" => "https://issuer.example/token" } }.freeze

  def test_invalid_options
    assert_raises(ArgumentError) { Client.new(**OPTIONS, issuer: "") }
    assert_raises(ArgumentError) { Client.new(**OPTIONS, issuer: "http://issuer.example") }
    assert_raises(ArgumentError) { Client.new(**OPTIONS, issuer: "bad url") }
    assert_raises(ArgumentError) { Client.new(**OPTIONS, timeout: 0) }
    assert_raises(ArgumentError) { Client.new(**OPTIONS, timeout: Float::INFINITY) }
    assert_raises(ArgumentError) { Client.new(**OPTIONS, client_secret: "plaintext") }
    assert_raises(ArgumentError) { Client.new(**OPTIONS, client_secret: OAuth::Secret.new("")) }
    assert_raises(ArgumentError) { Client.new(**OPTIONS, token_endpoint_auth_method: "client_secret_post") }
    assert_raises(ArgumentError) { Client.new(**OPTIONS, allow_insecure_endpoints: "true") }
    client = Client.new(**OPTIONS)
    assert_raises(ArgumentError) { client.authorize(extra: { state: "value" }) }
    assert_raises(ArgumentError) { client.authorize(extra: { "client_secret" => "value" }) }
    assert_raises(ArgumentError) { client.callback("https://app.example/cb?version=2&state=missing") }
  end

  def test_two_threads_claim_one_callback
    calls = Queue.new
    transport = lambda do |request, **|
      calls << request.method
      OAuth::Response.new(status: 200, body: '{"access_token":"example","token_type":"Bearer"}')
    end
    client = Client.new(**OPTIONS, transport: transport)
    url = client.authorize(extra: { "prompt" => "login" })
    state = URI.decode_www_form(URI.parse(url).query).to_h.fetch("state")
    callback = "#{OPTIONS.fetch(:redirect_uri)}&state=#{state}&code=example"
    workers = Array.new(2) do
      Thread.new do
        client.callback(callback)
        :issued
      rescue ArgumentError
        :refused
      end
    end

    assert_equal %i[issued refused], workers.map(&:value).sort
    assert_equal 1, calls.length
    refute_includes client.inspect, state
  end
end
