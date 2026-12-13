# frozen_string_literal: true

require "udibo/oauth2"

# One browser app. Its backend keeps the OAuth credentials.
class ExternalApp
  OAuth = Udibo::OAuth2
  PAGE = <<~HTML
    <!doctype html><html lang="en"><meta charset="utf-8"><title>My notes</title>
    <h1>My notes</h1><a href="/auth/login">Sign in</a>
    <output id="status"></output><button hidden>Sign out</button>
    <script src="/app.js"></script></html>
  HTML
  SCRIPT = <<~JS
    const output = document.querySelector("output");
    const logout = document.querySelector("button");
    const headers = {"X-CSRF":"1"};
    async function show() {
      const session = await fetch("/auth/session", {headers}).then(r => r.json());
      if (!session.isAuthenticated) {
        output.textContent = "Signed out";
        return;
      }
      document.querySelector("a").hidden = true;
      logout.hidden = false;
      output.textContent = "Signed in";
      const notes = await fetch("/api/notes", {headers});
      if (notes.ok) output.textContent = (await notes.json()).notes.join(", ");
    }
    logout.onclick = async () => {
      await fetch("/auth/logout", {method:"POST", headers, redirect:"manual"});
      location.assign("/");
    };
    show();
  JS

  def initialize(origin:, issuer:, client_id:, client_secret:, api_upstream:, transport: nil)
    @origin = origin
    local = origin.match?(%r{\Ahttp://127\.0\.0\.1:\d+\z})
    @bff = OAuth::Bff.new(origin: origin, issuer: issuer, client_id: client_id, client_secret: client_secret,
                          api_upstream: api_upstream, scope: "openid offline_access notes:read", transport: transport,
                          secure: !local, allow_insecure_endpoints: local)
  end

  def call(env)
    request = OAuth::Rack.request(env, origin: @origin)
    OAuth::Rack.response(handle(request))
  end

  def handle(request)
    case URI.parse(request.url).path
    when "/" then asset("text/html", PAGE)
    when "/app.js" then asset("text/javascript", SCRIPT)
    else @bff.call(request)
    end
  end

  private

  def asset(type, body)
    headers = [["content-type", "#{type}; charset=utf-8"], %w[cache-control no-store],
               ["content-security-policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'"]]
    OAuth::Response.new(status: 200, headers: headers, body: body)
  end
end
