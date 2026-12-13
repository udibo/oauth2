# frozen_string_literal: true

require_relative "test_helper"
require "stringio"

class RailsTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Adapter = OAuth::Rails
  ORIGIN = "https://api.example"
  COOKIES = ["first=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT", "next=2"].freeze

  class ProductsController < ActionController::API
    include Adapter::Controller

    Client = Data.define(:id)
    Reader = Struct.new(:access) do
      def get_token(value)
        access if access.access_token.matches?(value)
      end
    end
    TOKEN = OAuth::Token.new(access_token: OAuth::Secret.new("test"), client: Client.new("app"),
                             scope: OAuth::Scope.parse("read"))
    SERVER = OAuth::ResourceServer.new(token_reader: Reader.new(TOKEN))
    CLAIMS = ->(_) { { "roles" => ["staff"], "permissions" => ["list"] } }

    require_oauth2 SERVER, origin: ORIGIN, scope: "read", roles: ["staff"], permissions: ["list"],
                           claims: CLAIMS, only: :show
    require_oauth2 SERVER, origin: ORIGIN, roles: ["admin"], claims: CLAIMS, only: :edit
    require_oauth2 SERVER, origin: ORIGIN, scope: "write", only: :create

    def show
      render plain: "#{oauth_token.client.id}:#{request.body.read}"
    end

    def edit
      render plain: "denied"
    end

    def create
      render plain: "denied"
    end

    def index
      raise Udibo::HttpError.new(status: 409, detail: "busy", headers: { "set-cookie" => COOKIES })
    end
  end

  def dispatch(action, **)
    env = Rack::MockRequest.env_for("/", method: "POST", "HTTP_AUTHORIZATION" => "Bearer test", **)
    status, fields, body = ProductsController.action(action).call(env)
    [status, fields, body.each.to_a.join]
  ensure
    body&.close
  end

  def test_controller
    assert_equal "app:payload", dispatch(:show, input: "payload").last
    assert_equal 403, dispatch(:edit).first
    assert_equal 403, dispatch(:create).first
    assert_equal 413, dispatch(:show, input: "x" * 65_537).first
    assert_equal 400, dispatch(:show, "CONTENT_LENGTH" => "bad").first
    status, fields, body = dispatch(:index)

    assert_equal 409, status
    assert_equal "busy", JSON.parse(body).fetch("detail")
    assert_equal COOKIES, fields.fetch("set-cookie")
  end

  def test_missing_host_and_nested_require
    missing = LoadError.new("missing dependency")
    missing.define_singleton_method(:path) { "action_controller/railtie" }
    problem = assert_raises(LoadError) do
      Adapter.send(:load_framework) { |name| raise missing if name == missing.path }
    end

    assert_includes problem.message, "Install railties and actionpack"
    nested = LoadError.new("other dependency")
    raised = assert_raises(LoadError) { Adapter.send(:load_framework) { raise nested } }

    assert_same nested, raised
  end

  def test_configuration
    assert_raises(ArgumentError) { Adapter::Endpoint.new(nil, origin: "#{ORIGIN}/unexpected") }
    assert_raises(ArgumentError) { ProductsController.require_oauth2(nil, origin: ORIGIN, roles: ["admin"]) }
    assert_raises(ArgumentError) { ProductsController.require_oauth2(nil, origin: ORIGIN, permissions: [nil]) }
    app = Struct.new(:config).new(Struct.new(:filter_parameters).new([:existing]))
    Adapter::Railtie.initializers.find { |i| i.name == "udibo.oauth2" }.run(app)
    filter = ActiveSupport::ParameterFilter.new(app.config.filter_parameters)
    values = %w[existing password code_verifier access_token client_secret otp state HTTP_AUTHORIZATION].index_with("hidden")

    assert_equal ["[FILTERED]"], filter.filter(values).values.uniq
    assert_includes ActionDispatch::Routing::Mapper, Adapter::Routes
  end

  def test_endpoint_boundary
    log = StringIO.new
    bad = Adapter::Endpoint.new(->(_) { raise "sensitive" }, origin: ORIGIN, logger: Logger.new(log))

    assert_equal 413, bad.call(Rack::MockRequest.env_for("/", input: "x" * 65_537)).first
    assert_equal 400, bad.call({}).first
    result = bad.call(Rack::MockRequest.env_for("/"))

    assert_equal 500, result.first
    refute_includes result.last.join, "sensitive"
    refute_includes log.string, "sensitive"
    error = Adapter::Endpoint.new(->(_) { raise Udibo::HttpError.new(status: 409) }, origin: ORIGIN)

    assert_equal 409, error.call(Rack::MockRequest.env_for("/")).first
  end
end
