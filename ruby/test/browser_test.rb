# frozen_string_literal: true

require_relative "test_helper"

class BrowserTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Browser = OAuth.const_get(:Browser)

  def test_cookie_header
    JSON.parse(File.read("../conformance/vectors/bff-cookie-header.json")).fetch("cases").each do |row|
      value = Browser.cookie(row["cookie"], row["cookie_name"])
      row["value"] ? assert_equal(row["value"], value, row["name"]) : assert_nil(value, row["name"])
    end
  end

  def test_proxy_paths
    JSON.parse(File.read("../conformance/vectors/bff-proxy-url.json")).fetch("cases").each do |row|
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
    data = JSON.parse(File.read("../conformance/vectors/bff-auth-request-cookie.json"))
    store = cookies(data)

    data.fetch("sealed").each_value do |value|
      assert_equal data.fetch("pending"), store.pending(value)
    end
  end

  def test_session_cookies
    data = JSON.parse(File.read("../conformance/vectors/bff-session-cookie.json"))
    store = cookies(data)
    { "sealed" => "session", "sealed_minimal" => "minimal" }.each do |key, expected|
      data.fetch(key).each_value do |value|
        assert_equal data.fetch(expected), store.session(value)
      end
    end
  end

  private

  def cookies(data)
    clock = OAuth::Testing::ManualClock.new(now: Time.at(Rational(data.fetch("now_ms"), 1000)))
    OAuth.const_get(:BrowserCookies).new(OAuth::Secret.new(data.fetch("secret")), data.fetch("key_context"), clock)
  end
end
