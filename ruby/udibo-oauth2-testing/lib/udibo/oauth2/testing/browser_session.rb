# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # Build wrapped Cookie headers against the actual BFF storage and clock.
      # Pass header.expose only at the test request boundary.
      class BrowserSession
        # Select a BFF configured for a test application.
        # @example
        #   app = Udibo::OAuth2::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web")
        #   Udibo::OAuth2::Testing::BrowserSession.new(app)
        def initialize(bff)
          @clock = bff.clock
          @name = bff.session_cookie_name
          @store = bff.session_store
        end

        # Seed a browser session without contacting an authorization server.
        # @example
        #   app = Udibo::OAuth2::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web")
        #   Udibo::OAuth2::Testing::BrowserSession.new(app).create(user: {"sub" => "person"})
        def create(tokens: {}, user: nil, expires_at: nil, created_at: nil, updated_at: nil)
          now = @clock.now
          values = { "token_type" => "Bearer", "access_token" => Crypto.random_token }.merge(tokens)
          row = { tokens: values, user: user, expires_at: expires_at || (now + 3600),
                  created_at: created_at || now, updated_at: updated_at || now }
          SessionRecord.stored(row)
          header(@store.create(row))
        end

        # Register an access token for a protected API before creating the session.
        # @example
        #   app = Udibo::OAuth2::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web")
        #   client = Data.define(:id).new("web")
        #   fixture = Udibo::OAuth2::Testing::MemoryAuthorizationServer.new(clients: [{client: client}])
        #   browser = Udibo::OAuth2::Testing::BrowserSession.new(app)
        #   browser.authenticate(token_store: fixture.services.fetch(:tokens), client: client)
        def authenticate(token_store:, client:, user: nil, scope: nil, lifetime: 3600, claims: nil)
          expiry = @clock.now + lifetime
          token = token_store.save(Token.new(access_token: Crypto.random_token, client: client, user: user,
                                             access_token_expires_at: expiry, scope: scope))
          create(tokens: { "access_token" => token.access_token }, expires_at: token.access_token_expires_at, user: claims)
        end

        # Read the current snapshot from a wrapped Cookie header or bare cookie value.
        # @example
        #   app = Udibo::OAuth2::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web")
        #   browser = Udibo::OAuth2::Testing::BrowserSession.new(app)
        #   browser.read(browser.create)
        def read(cookie)
          @store.read(key(cookie))
        end

        # Age the browser access token and return the replacement header, including for sealed sessions.
        # @example
        #   app = Udibo::OAuth2::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web")
        #   browser = Udibo::OAuth2::Testing::BrowserSession.new(app)
        #   browser.expire(browser.create)
        def expire(cookie, at: nil)
          id = key(cookie)
          store = @store
          row = store.read(id) || raise(ArgumentError, "session unavailable")
          now = @clock.now
          aged = row.merge(expires_at: at || (now - 1), updated_at: now)
          header(store.update(id, aged))
        end

        private

        def key(cookie)
          text = cookie.expose
          return cookie unless text.include?("=")

          Secret.new(Browser.cookie(text, @name) || raise(ArgumentError, "missing session cookie"))
        end

        def header(id)
          Secret.new("#{@name}=#{id.expose}")
        end
      end
    end
  end
end
