# frozen_string_literal: true

require_relative "test_helper"

class BffClientTest < Minitest::Test
  OAuth = Udibo::OAuth2
  ORIGIN = "https://app.example"

  def test_ruby_adapter_with_a_real_session
    app = OAuth::Bff.new(origin: ORIGIN, issuer: "https://issuer.example", client_id: "web")
    browser = OAuth::Testing::BrowserSession.new(app)
    cookie = browser.create(user: { "displayName" => "A", "display_name" => "B" })
    client = OAuth::BffClient.new(origin: ORIGIN, cookie: cookie, transport: ->(request, **) { app.call(request) })
    events = []
    stop = client.subscribe { |event| events << event.fetch(:type) }

    assert_equal "A", client.user.fetch("displayName")
    assert_equal "B", client.renew_session.fetch(:user).fetch("display_name")
    assert_equal "#{ORIGIN}/auth/login?return_to=%2Fa", client.login(return_to: "/a")
    scoped = []
    result = client.with_subscription(->(event) { scoped << event.fetch(:type) }) { client.logout }

    assert_instance_of OAuth::Secret, result
    assert_equal [:logged_out], scoped
    stop.call

    assert_nil client.user
    assert_equal [:logged_out], events
  end

  def test_client_settings
    ["/", "https://app.example/path", "http://example.org", "https://[", "https://me@app.example"].each do |origin|
      assert_raises(ArgumentError) { OAuth::BffClient.new(origin: origin) }
    end
    [{ csrf_header: "Host" }, { csrf_value: OAuth::Secret.new("") }, { timeout_seconds: 0 }, { paths: { x: "/" } },
     { paths: { session: "//x" } }, { paths: { session: "/auth/login" } }].each do |options|
      assert_raises(ArgumentError) { OAuth::BffClient.new(origin: ORIGIN, **options) }
    end
    client = OAuth::BffClient.new(origin: ORIGIN, transport: ->(*) { flunk })
    assert_raises(ArgumentError) { client.subscribe }
    assert_raises(ArgumentError) { client.request(method: "GET", url: "https://app.example.net/data") }
    assert_raises(ArgumentError) { client.request(method: "GET", url: ORIGIN, headers: [%w[Host example]]) }
  end

  def test_ruby_cookie_adapter_and_observers
    clock = OAuth::Testing::ManualClock.new(now: Time.at(0))
    calls = []
    replies = [
      OAuth::Response.new(status: 200, headers: [["set-cookie", "oauth2_session=a; Path=/; Max-Age=3; HttpOnly"],
                                                 ["set-cookie", "app=b; Path=/; Max-Age=30"]]),
      OAuth::Response.new(status: 401), OAuth::Response.new(status: 200), OAuth::Response.new(status: 503)
    ]
    client = OAuth::BffClient.new(origin: "http://localhost", clock: clock, transport: lambda { |request, **|
      calls << request
      replies.shift || raise(IOError)
    })
    events = []
    client.subscribe { raise IOError }
    client.subscribe { |event| events << event.fetch(:type) }
    2.times { client.request(method: "GET", url: "http://localhost/") }

    assert_equal "oauth2_session=a", calls.last.header("cookie")
    clock.advance(milliseconds: 3000)
    client.request(method: "GET", url: "http://localhost/")

    assert_nil calls.last.header("cookie")
    assert_raises(OAuth::Error) { client.logout }
    assert_nil client.user
    assert_equal %i[logged_out error], events
  end
end
