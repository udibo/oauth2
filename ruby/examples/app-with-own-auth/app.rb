# frozen_string_literal: true

require "udibo/oauth2/rails"
require "udibo/oauth2/testing"
require "udibo/oauth2/identity"
require_relative "../api-service/app"
require_relative "../app-with-external-auth/app"

# A disposable Rails application. The only registered client is this application.
class NotesApp
  OAuth = Udibo::OAuth2
  User = Data.define(:id)
  Client = Data.define(:id, :grant_types, :token_endpoint_auth_method, :redirect_uris, :post_logout_redirect_uris,
                       :id_token_signed_response_alg, :access_token_format, :dpop_bound_access_tokens)

  # An account repository for the example's single local user.
  class Accounts
    def initialize(user, password)
      @user = user
      @credential = OAuth::Identity::PasswordHasher.new.create(password)
    end

    def find_by_identifier(name)
      @user if @user.id == name
    end

    def get_credential(id)
      @credential if @user.id == id
    end
  end

  def initialize(origin:, password:, clock: OAuth::Clock.new)
    @origin = origin
    @clock = clock
    @forms = OAuth::MemoryAuthRequestStorage.new(limit: 500)
    user = User.new("alex")
    @identity = OAuth::Identity::Service.new(users: Accounts.new(user, password), elapsed_clock: clock)
    client = Client.new("notes", %w[authorization_code refresh_token], "client_secret_basic",
                        ["#{origin}/auth/callback"], [], nil, "opaque", false)
    secret = OAuth::Secret.new(SecureRandom.hex(32))
    @issuer = OAuth::Testing::MemoryAuthorizationServer.new(
      issuer: origin, clock: clock, users: [{ user: user }], clients: [{ client: client, secret: secret }],
      allow_insecure_issuer: origin.start_with?("http://127.0.0.1:"), device_code: false, client_credentials: false,
      signing_keys: [OAuth::SigningKey.generate], scopes: OAuth::Scope.parse("openid offline_access notes:read"),
      login: ->(_, _) { { "user" => user.id, "approve" => "requested" } }
    )
    @api = NotesApi.new(@issuer.services.fetch(:tokens), clock: clock)
    @web = ExternalApp.new(origin: origin, issuer: origin, client_id: client.id, client_secret: secret,
                           api_upstream: "https://notes.example", transport: method(:send_request))
    handler = method(:dispatch)
    @routes = ActionDispatch::Routing::RouteSet.new
    @routes.draw do
      extend Udibo::OAuth2::Rails::Routes

      mount_oauth2 handler, at: "/", as: :notes, origin: origin
    end
  end

  def call(env)
    return [400, {}, []] unless env["HTTP_HOST"] == URI.parse(@origin).authority

    @routes.call(env)
  end

  private

  # The in-process transport has two fixed destinations.
  def send_request(request, **)
    return @api.call(request) if request.url.start_with?("https://notes.example/")

    @issuer.call(request, **)
  end

  def dispatch(request)
    case URI.parse(request.url).path
    when "/authorize" then login_form(request)
    when "/approve" then approve(request)
    when "/.well-known/oauth-authorization-server", "/.well-known/openid-configuration", "/jwks", "/token", "/revoke"
      @issuer.call(request)
    else @web.handle(request)
    end
  end

  def login_form(request)
    return OAuth::Response.new(status: 405) unless request.method == "GET"

    handle = OAuth::Secret.new(SecureRandom.hex(32))
    csrf = OAuth::Secret.new(SecureRandom.hex(32))
    @forms.set(handle, { created_at: @clock.now, csrf: csrf, request: request })
    secure = @origin.start_with?("https:") ? "; Secure" : ""
    cookie = "approval=#{handle.expose}; Path=/approve; HttpOnly; SameSite=Lax; Max-Age=300#{secure}"
    body = <<~HTML
      <!doctype html><html lang="en"><meta charset="utf-8"><title>Sign in</title>
      <h1>Sign in to My notes</h1>
      <form method="post" action="/approve">
        <input type="hidden" name="csrf" value="#{csrf.expose}">
        <label>Username <input name="username" autocomplete="username"></label>
        <label>Password <input name="password" type="password" autocomplete="current-password"></label>
        <button>Sign in and allow reading notes</button>
      </form></html>
    HTML
    csp = "default-src 'none'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
    fields = [%w[content-type text/html], %w[cache-control no-store], ["referrer-policy", "same-origin"],
              ["set-cookie", cookie], ["content-security-policy", csp]]
    OAuth::Response.new(status: 200, body: body, headers: fields)
  end

  def approve(request)
    reject = OAuth::Response.new(status: 403, headers: [%w[cache-control no-store]])
    return reject unless request.method == "POST" && request.header("origin") == @origin

    cookie = request.header("cookie").to_s[/\bapproval=([a-f0-9]{64})\b/, 1]
    row = cookie && @forms.take(OAuth::Secret.new(cookie))
    return reject unless row && @clock.now < row.fetch(:created_at) + 300

    pairs = URI.decode_www_form(request.body)
    fields = pairs.to_h
    return reject unless fields.size == pairs.size && row.fetch(:csrf).matches?(fields["csrf"].to_s)

    user = @identity.sign_in(identifier: fields.fetch("username", ""),
                             password: OAuth::Secret.new(fields.fetch("password", "")))
    return reject unless user

    @issuer.call(row.fetch(:request))
  end
end
