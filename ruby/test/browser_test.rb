# frozen_string_literal: true

require_relative "test_helper"

class BrowserTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Browser = OAuth.const_get(:Browser)
  def test_browser_path_stack
    assert_equal "/a/b", Browser.normalized_path("/a/./c/%2E./b?q=/%2e#fragment")
    assert_equal "//b", Browser.normalized_path("/a/..//b")
    assert_equal "/a/", Browser.normalized_path("/a/b/..")
    assert_equal "/a/", Browser.normalized_path("/a/.")
  end

  def test_ruby_encoding_and_configuration
    assert_equal "/", OAuth.safe_return_to("/\xff".b)
    assert_equal "/", OAuth.safe_return_to("/\u{1f310}", max_length: 2)
    assert_equal "/\u{1f310}", OAuth.safe_return_to("/\u{1f310}".b, max_length: 3)
    assert_raises(ArgumentError) { OAuth.safe_return_to("/", max_length: -1) }
    assert_raises(ArgumentError) { OAuth.login_continuation("/", authorize_endpoint: "a b") }
    assert_equal "/auth/login?return_to=%2F%C3%A9%20a", OAuth.login_continuation("/é a".b)
    assert_equal "/start?state=x", OAuth.login_continuation("/start?state=x", authorize_endpoint: "/start")
  end

  def test_proxy_configuration_is_snapshotted_and_cannot_override_forbidden_fields
    settings = { origin: "https://app.example", issuer: "https://issuer.example", client_id: "web" }

    [nil, "x-trace", [:trace], ["x-header\n"]].each do |names|
      assert_raises(ArgumentError) { OAuth::Bff.new(**settings, forward_headers: names) }
    end
    names = %w[X-Test cookie cookie2 x-csrf dpop authorization accept-encoding host forwarded x-forwarded-for x-trace]
    bff = OAuth::Bff.new(**settings, forward_headers: names)
    names << "later"
    request = OAuth::Request.new(method: "GET", url: "https://app.example/api",
                                 headers: names.map { |name| [name, "value"] } + [%w[connection x-trace]])

    assert_equal [%w[x-test value]], bff.send(:filtered, request)
  end

  def test_cookie_header
    SharedInputs.vector("bff-cookie-header").fetch("cases").each do |row|
      value = Browser.cookie(row["cookie"], row["cookie_name"])
      row["value"] ? assert_equal(row["value"], value, row["name"]) : assert_nil(value, row["name"])
    end
  end

  def test_proxy_paths
    SharedInputs.vector("bff-proxy-url").fetch("cases").each do |row|
      resolve = lambda {
        Browser.proxy_url(row.fetch("base"), row.fetch("request_url"), strip_prefix: row.fetch("strip_prefix", ""))
      }
      if row["error"]
        error = assert_raises(ArgumentError, row["name"], &resolve)
        assert_equal row["error"], error.message
      else
        assert_equal row.fetch("url"), resolve.call, row["name"]
      end
    end
  end

  def test_pending_cookies
    data = SharedInputs.vector("bff-auth-request-cookie")
    store = cookies(data)

    data.fetch("sealed").each_value do |value|
      assert_equal data.fetch("pending"), store.pending(value)
    end
  end

  def test_session_cookies
    data = SharedInputs.vector("bff-session-cookie")
    store = cookies(data)
    { "sealed" => "session", "sealed_minimal" => "minimal" }.each do |key, expected|
      data.fetch(key).each_value do |value|
        row = OAuth::SessionRecord.restore(store.session(value))

        assert_equal data.fetch(expected), OAuth::SessionRecord.stored(row)
      end
    end
  end

  private

  def cookies(data)
    clock = OAuth::Testing::ManualClock.new(now: Time.at(Rational(data.fetch("now_ms"), 1000)))
    OAuth.const_get(:BrowserCookies).new(OAuth::Secret.new(data.fetch("secret")), data.fetch("key_context"), clock)
  end
end
