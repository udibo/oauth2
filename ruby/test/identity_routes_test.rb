# frozen_string_literal: true

require_relative "test_helper"
require "rack/mock"
require "udibo/oauth2/identity"

class IdentityRoutesTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Identity = OAuth::Identity
  ORIGIN = "https://app.example"

  def setup
    @service = Object.new
    @calls = []
    calls = @calls
    account = Data.define(:id).new("one")
    @service.define_singleton_method(:sign_up) do |**options|
      calls << options
      account
    end
    @service.define_singleton_method(:sign_in) do |**options|
      calls << options
      account if options[:identifier] == "one"
    end
    @service.define_singleton_method(:request_password_reset) { |email| calls << email }
    @service.define_singleton_method(:reset_password) { |**options| options.fetch(:token).matches?("valid") }
    @service.define_singleton_method(:verify_email) { |_, session_user_id:| { status: session_user_id, user_id: "one" } }
    headers = [["set-cookie", "a=1"], ["set-cookie", "b=2"]]
    @options = { on_authenticated: ->(_request, _user, _action) { OAuth::Response.new(status: 204, headers: headers) },
                 session_user_id: ->(_request) { @status }, allowed_origins: ["https://other.example"] }
    @app = Identity::Routes.new(@service, **@options).rack(origin: ORIGIN)
  end

  def test_rack_form_and_profile_adapter
    status, headers = post("/signup", JSON.generate("displayName" => "A", "display_name" => "B", "password" => "value"))

    assert_equal 204, status
    assert_equal %w[a=1 b=2], headers.fetch("set-cookie")
    assert_equal({ "displayName" => "A", "display_name" => "B" }, @calls.first.fetch(:profile))
    assert_instance_of OAuth::Secret, @calls.first.fetch(:password)
    assert_equal 400, post("/signup", "{}").first
    assert_equal 401, post("/signin", "{}").first
    assert_equal 204, post("/signin", "identifier=one&password=value",
                           "CONTENT_TYPE" => "application/x-www-form-urlencoded").first
    assert_equal 200, post("/password/reset-request", "{}").first
    assert_equal 400, post("/password/reset", "{}").first
    assert_equal 200, post("/password/reset", '{"token":"valid"}').first
    { "sign-in-required" => 401, "wrong-account" => 403, "invalid" => 400, "expired" => 400,
      "success" => 200 }.each do |value, expected|
      @status = value

      assert_equal expected, post("/email/verify", '{"token":"value"}').first
    end
  end

  def test_rack_origins_and_size_limits
    assert_equal 403, post("/signin", "{}", "HTTP_ORIGIN" => "https://outside.example").first
    assert_equal 403, post("/signin", "{}", "HTTP_ORIGIN" => "null").first
    assert_equal 403, post("/signin", "{}", "HTTP_SEC_FETCH_SITE" => "cross-site").first
    [ORIGIN, "https://other.example"].each do |origin|
      assert_equal 401, post("/signin", "{}", "HTTP_ORIGIN" => origin).first
    end
    assert_equal 400, post("/signin", "{}", "CONTENT_LENGTH" => "bad").first
    assert_equal 413, post("/signin", "x" * 65_537).first
    assert_equal 400, post("/signin", "{").first
    assert_equal 400, post("/signin", '{"password":false}').first
    assert_equal 404, post("/unknown", "{}").first
    assert_equal 405, @app.call(Rack::MockRequest.env_for("/signin")).first
  end

  def test_outermost_exception_and_retry_header
    def @service.request_password_reset(*)
      raise Identity::Error.new("rate_limited", retry_after_ms: 1001)
    end
    status, headers = post("/password/reset-request", "{}")

    assert_equal 429, status
    assert_equal "2", headers.fetch("retry-after")
    def @service.sign_in(**)
      raise IOError
    end

    assert_equal 500, post("/signin", "{}").first
  end

  def test_route_configuration
    [{ csrf: nil }, { paths: { signup: "/" } }, { paths: { sign_in: "/signup" } },
     { paths: { sign_in: "/bad path" } }, { allowed_origins: ["https://app.example/path"] }].each do |options|
      assert_raises(ArgumentError) { Identity::Routes.new(@service, **@options, **options) }
    end
    app = Identity::Routes.new(@service).rack(origin: ORIGIN)

    assert_equal 404, app.call(Rack::MockRequest.env_for("/signin", method: "POST")).first
  end

  private

  def post(path, body, headers = {})
    env = Rack::MockRequest.env_for(path, method: "POST", input: body, "CONTENT_TYPE" => "application/json")
    @app.call(env.merge(headers))
  end
end
