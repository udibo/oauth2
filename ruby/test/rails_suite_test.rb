# frozen_string_literal: true

require_relative "test_helper"
require_relative "../conformance/bff"

class RailsSuiteTest < Minitest::Test
  # Keep control routes outside the application, exactly like a mounted server.
  module Mounted
    def call(env)
      if env.fetch("PATH_INFO").start_with?("/__conformance/")
        result = super
        install if @mounted_origin != origin || !@mounted_bff.equal?(browser_handler)
        return result
      end

      @routes.call(env)
    end

    def install
      host = self
      @mounted_origin = origin
      @mounted_bff = browser_handler
      handler = @mounted_bff || host.method(:dispatch)
      @routes = ActionDispatch::Routing::RouteSet.new
      @routes.draw do
        extend Udibo::OAuth2::Rails::Routes

        mount_oauth2(handler, at: "/", as: :oauth, origin: host.origin)
      end
    end

    def browser_handler
      @lock.synchronize { @app if @app.is_a?(OAuth::Bff) }
    end

    def origin = @public_origin || @origin

    def dispatch(request)
      app, resource = @lock.synchronize { [@app, @resource] }
      path = URI.parse(request.url).path
      return app.call(request) unless resource && %w[/__resource /__resource/bearer-only].include?(path)

      resource = @bearer if path.end_with?("bearer-only")
      resource.protect(request) do |token|
        OAuth::Response.new(status: 200, headers: [["content-type", "application/json"]],
                            body: JSON.generate(sub: token.user&.id, client_id: token.client.id, scope: token.scope&.to_s))
      end
    end

    OAuth = Udibo::OAuth2
  end

  def test_server_routes
    run_suite(ServerHarness.new, "--target")
  end

  def test_bff_routes
    run_suite(BffHarness.new, "--bff-target")
  end

  private

  def run_suite(app, target)
    app.extend(Mounted)
    url = app.start
    app.install

    assert system("node", "../conformance/runner/src/cli.ts", target, url, "--lang", "ruby")
  ensure
    app.stop
  end
end
