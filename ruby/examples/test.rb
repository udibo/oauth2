# frozen_string_literal: true

require "minitest/autorun"
require "rack/mock"
require_relative "app-with-own-auth/app"

# Consumer checks use the installed gems and real Rack requests.
class ExampleTest < Minitest::Test
  OAuth = Udibo::OAuth2
  ORIGIN = "https://app.example"

  def test_read_scope
    fixture = OAuth::Testing::MemoryAuthorizationServer.new
    client = Data.define(:id).new("notes")
    fixture.services.fetch(:clients).add(client)
    reader = fixture.services.fetch(:tokens)
    api = NotesApi.new(reader)
    url = "https://notes.example/notes"

    assert_equal 401, api.call(OAuth::Request.new(method: "GET", url: url)).status
    { "other" => 403, "notes:read" => 200 }.each do |scope, expected|
      key = OAuth::Secret.new(SecureRandom.hex(32))
      reader.save(OAuth::Token.new(client: client, access_token: key, scope: OAuth::Scope.parse(scope)))
      request = OAuth::Request.new(method: "GET", url: url, headers: [["authorization", "Bearer #{key.expose}"]])

      assert_equal expected, api.call(request).status
    end
  end

  def test_external
    issuer = "https://provider.example"
    secret = OAuth::Secret.new(SecureRandom.hex(32))
    client = NotesApp::Client.new("web", %w[authorization_code refresh_token], "client_secret_basic",
                                  ["#{ORIGIN}/auth/callback"], [], nil, "opaque", false)
    provider = OAuth::Testing::MemoryAuthorizationServer.new(issuer: issuer,
                                                             users: [{ user: NotesApp::User.new("alex") }],
                                                             clients: [{ client: client, secret: secret }],
                                                             login: lambda { |_, _|
                                                               { "user" => "alex", "approve" => "requested" }
                                                             }, signing_keys: [OAuth::SigningKey.generate])
    api = NotesApi.new(provider.services.fetch(:tokens))
    transport = lambda do |request, **opts|
      request.url.start_with?("https://notes.example/") ? api.call(request) : provider.call(request, **opts)
    end
    @app = ExternalApp.new(origin: ORIGIN, issuer: issuer, client_id: "web", client_secret: secret,
                           api_upstream: "https://notes.example", transport: transport)
    start = visit("/auth/login")
    callback = provider.call(OAuth::Request.new(method: "GET", url: start["location"]))
    complete(callback.header("location"))
  end

  def test_rails
    password = OAuth::Secret.new(SecureRandom.hex)
    @app = NotesApp.new(origin: ORIGIN, password: password)
    page = visit(visit("/auth/login")["location"])
    assert_equal 200, page.status
    csrf = page.body[/name="csrf" value="([^"]+)"/, 1]
    data = URI.encode_www_form(username: "alex", password: password.expose, csrf: csrf)
    approval = visit("/approve", method: "POST", input: data)
    assert_equal 302, approval.status
    assert_equal 403, visit("/approve", method: "POST", input: data).status
    complete(approval["location"])
  end

  private

  def visit(path, method: "GET", input: "", csrf: false)
    @cookies ||= {}
    env = { "HTTP_HOST" => "app.example", "HTTP_ORIGIN" => ORIGIN, :input => input,
            "HTTP_COOKIE" => @cookies.map { |k, v| "#{k}=#{v}" }.join("; ") }
    env["HTTP_X_CSRF"] = "1" if csrf
    url = URI.join(ORIGIN, path)
    raise ArgumentError unless url.origin == ORIGIN

    response = Rack::MockRequest.new(@app).request(method, url.to_s, env)
    Array(response["set-cookie"]).each do |field|
      key, value = field.partition(";").first.split("=", 2)
      @cookies[key] = value
    end
    response
  end

  def complete(location)
    assert_equal 302, visit(location).status
    assert_equal 403, visit("/api/notes").status
    notes = visit("/api/notes", csrf: true)
    assert_equal 200, notes.status
    assert_equal "alex", JSON.parse(notes.body).fetch("subject")
    assert_includes notes["cache-control"], "no-store"
    visit("/auth/logout", method: "POST", csrf: true)
    assert_equal 401, visit("/api/notes", csrf: true).status
  end
end
