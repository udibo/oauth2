# frozen_string_literal: true

require "udibo/oauth2/testing"

module Udibo
  module OAuth2
    # Local browser integration fixtures.
    module Testing
      # Start a disposable development provider. The host supplies Puma.
      # A block receives the issuer after binding and always closes the listener.
      # @example
      #   require "udibo/oauth2/testing/dev"
      #   Udibo::OAuth2::Testing::Dev.run(["--help"], output: StringIO.new)
      class Dev
        HELP = "Usage: udibo-oauth2 idp dev [--config FILE] [--port PORT] [--hostname HOST] [--issuer URL] " \
               "[--unsafe-remote-access]"
        DEMO = {
          "consent" => "auto",
          "users" => [{ "id" => "user-1", "username" => "alice@example.com", "password" => "password" }],
          "clients" => [{ "id" => "app", "redirectUris" => ["http://127.0.0.1:3000/callback"],
                          "grants" => %w[authorization_code refresh_token] }]
        }.freeze
        private_constant :HELP, :DEMO

        # Supply command arguments, output and the optional signing key environment.
        # @example
        #   require "stringio"
        #   Udibo::OAuth2::Testing::Dev.run(["--help"], output: StringIO.new)
        def self.run(arguments, output: $stdout, env: ENV, clock: Clock.new)
          return output.puts(HELP) if arguments.intersect?(%w[--help -h])

          require "puma"
          flags = parse(arguments.dup)
          file = flags["--config"]
          config = file ? decode(File.binread(file, 1_048_577)) : DEMO
          host = flags.fetch("--hostname", config.fetch("hostname", "127.0.0.1"))
          host = "127.0.0.1" if host == "localhost"
          port = flags.fetch("--port", config.fetch("port", 9000)).to_s
          raise ArgumentError unless /\A\d{1,5}\z/.match?(port) && port.to_i <= 65_535

          address = IPAddr.new(host)
          remote = flags.key?("--unsafe-remote-access")
          raise ArgumentError if !remote && !address.loopback?

          # @type var providers: Array[Provider]
          providers = Array.new(0)
          server = Puma::Server.new(->(rack_env) { providers.fetch(0).call(rack_env) })
          listener = server.add_tcp_listener(address.to_s, port.to_i)
          bound = listener.local_address
          raise ArgumentError if !remote && !IPAddr.new(bound.ip_address).loopback?

          name = address.ipv6? ? "[#{address}]" : address.to_s
          issuer = flags.fetch("--issuer", config.fetch("issuer", "http://#{name}:#{bound.ip_port}"))
          raw = env["IDP_SIGNING_KEY"]
          keys = raw ? decode(raw) : config["signingKey"]
          raise ArgumentError if (raw || config.key?("signingKey")) && !keys

          providers << Provider.new(issuer, config, keys, clock)
          thread = server.run
          algorithms = providers.fetch(0).algorithms
          output.puts "ID token algorithms: #{algorithms.join(', ')} " \
                      "(default #{algorithms.first}, client option idTokenSignedResponseAlg)"
          output.puts "Development only. Listening on #{issuer}"
          output.flush
          block_given? ? yield(issuer) : thread.join
        ensure
          server&.stop(true) if thread
          listener&.close
        end

        def self.parse(args)
          # @type var flags: Hash[String, String]
          flags = {}
          until args.empty?
            name, separator, inline = args.shift.to_s.partition("=")
            raise ArgumentError if flags.key?(name)

            if name == "--unsafe-remote-access" && separator.empty?
              flags[name] = "yes"
            else
              raise ArgumentError unless %w[--config --port --hostname --issuer].include?(name)

              value = separator.empty? ? args.shift : inline
              raise ArgumentError if !value || value.empty? || value.start_with?("--")

              flags[name] = value
            end
          end
          flags
        end

        def self.decode(raw)
          text = raw.dup.force_encoding(Encoding::UTF_8)
          raise ArgumentError unless text.bytesize <= 1_048_576 && text.valid_encoding?

          JSON.parse(text, object_class: UniqueMembers, allow_duplicate_key: false, freeze: true)
        end
        private_class_method :parse, :decode

        # One isolated fixture. Login state lives in short-lived opaque cookies.
        class Provider
          Client = Data.define(:id, :grant_types, :token_endpoint_auth_method, :redirect_uris, :post_logout_redirect_uris,
                               :id_token_signed_response_alg, :access_token_format, :dpop_bound_access_tokens)
          User = Data.define(:id, :claims)
          CLAIMS = {
            "profile" => %w[name family_name given_name middle_name nickname preferred_username profile picture website
                            gender birthdate zoneinfo locale updated_at],
            "email" => %w[email email_verified], "phone" => %w[phone_number phone_number_verified], "address" => ["address"]
          }.freeze
          EMPTY_CLAIMS = Hash.new(nil).freeze
          NO_URIS = Array.new(0).freeze
          USER_KEYS = %w[id username password claims].freeze
          CLIENT_KEYS = %w[id secret redirectUris postLogoutRedirectUris idTokenSignedResponseAlg grants].freeze
          CONFIG = %w[issuer hostname port users clients consent signingAlgorithms signingKey scopesSupported
                      requirePKCE].freeze

          def initialize(issuer, config, keys, clock)
            uri = URI.parse(issuer)
            unless uri.is_a?(URI::HTTP) && uri.hostname && !uri.userinfo && uri.path.to_s.empty? &&
                   !uri.query && !uri.fragment
              raise ArgumentError
            end
            raise ArgumentError unless (config.keys - CONFIG).empty? && config.fetch("consent", "auto") == "auto"

            @issuer = issuer
            @host = uri.authority
            @clock = clock
            @sessions = MemorySessionStore.new(clock: clock, max_age: 3600)
            @forms = MemoryAuthRequestStorage.new(limit: 1024)
            @users = MemoryUserService.new
            clients = MemoryClientService.new(users: @users)
            @keys = signing_keys(keys, config)
            supported = seed_users(config.fetch("users"))
            grants = config.fetch("clients").flat_map { |client| register(clients, client) }
            @clients = clients
            codes = MemoryAuthorizationCodeService.new(users: @users, clients: clients, clock: clock)
            @tokens = MemoryTokenStore.new(users: @users, clients: clients, clock: clock, codes: codes)
            pkce = config.fetch("requirePKCE", true)
            raise ArgumentError unless [true, false].include?(pkce)

            @settings = { users: @users, clock: clock, allow_insecure_issuer: true,
                          scopes: Scope.new(config.fetch("scopesSupported", %w[openid profile email])),
                          signing_keys: @keys, claims: method(:claims), claims_supported: supported,
                          authorization_code: grants.include?("authorization_code"), codes: codes,
                          refresh_token: grants.include?("refresh_token"), require_pkce: pkce,
                          client_credentials: grants.include?("client_credentials") }
          end

          def call(env)
            return OAuth2::Rack.response(Response.new(status: 400)) unless env["HTTP_HOST"] == @host

            request = OAuth2::Rack.request(env, origin: @issuer)
            result = handle(request)
            OAuth2::Rack.response(result)
          rescue StandardError
            OAuth2::Rack.response(Response.new(status: 400))
          end

          def algorithms
            @keys.signing_algorithms
          end

          private

          def signing_keys(keys, config)
            if keys
              RotatingSigningKeyProvider.load(Secret.new(JSON.generate(keys)))
            else
              algorithms = config.fetch("signingAlgorithms", %w[ES256 RS256])
              raise ArgumentError if algorithms.empty?

              StaticSigningKeyProvider.new(algorithms.map { |alg| SigningKey.generate(algorithm: alg) })
            end
          end

          def seed_users(rows)
            rows.flat_map do |row|
              raise ArgumentError unless (row.keys - USER_KEYS).empty?

              name = row.fetch("username")
              claims = { "preferred_username" => name }.merge(row.fetch("claims", EMPTY_CLAIMS))
              user = User.new(row.fetch("id"), claims)
              @users.add(user, username: name, password: Secret.new(row.fetch("password")))
              claims.keys
            end.uniq
          end

          def register(clients, row)
            raise ArgumentError unless (row.keys - CLIENT_KEYS).empty?

            grants = row.fetch("grants")
            raise ArgumentError unless (grants - %w[authorization_code refresh_token client_credentials]).empty?

            alg = row["idTokenSignedResponseAlg"]
            raise ArgumentError if alg && !@keys.signing_algorithms.include?(alg)

            secret = row["secret"] && Secret.new(row["secret"])
            client = Client.new(row.fetch("id"), grants, secret ? "client_secret_basic" : "none",
                                row.fetch("redirectUris", NO_URIS), row.fetch("postLogoutRedirectUris", NO_URIS),
                                alg, "opaque", false)
            clients.add(client, secret: secret)
            grants
          end

          def claims(user, scope, context = nil)
            fields = user.claims.reject do |key, _|
              CLAIMS.any? { |name, fields| fields.include?(key) && !scope&.include?(name) }
            end
            context ? fields.merge(context.slice("amr")) : fields
          end

          def cookie(name, value, age)
            secure = @issuer.start_with?("https:") ? "; Secure" : ""
            ["set-cookie", "#{name}=#{value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=#{age}#{secure}"]
          end

          def handle(request)
            uri = URI.parse(request.url)
            header = request.header("cookie")
            sid = Browser.cookie(header, "udibo_dev")
            key = Secret.new(sid) if sid && !sid.empty?
            row = @sessions.read(key) if key
            # @type var fields: Udibo::OAuth2::headers
            fields = []
            if uri.path == "/authorize" && request.method == "POST"
              post = HttpBoundary.form(request, 65_536)
              return authorize_post(request, post) unless post.key?("csrf") || post.key?("password") || post.key?("username")

              row = sign_in(request, header)
              return Response.new(status: 403) unless row

              @sessions.destroy(key) if key
              fields << cookie("udibo_dev", @sessions.create(row).expose, 3600)
              fields << cookie("udibo_form", "", 0)
              request = Request.new(method: "GET", url: request.url)
            end
            login = lambda do |_, _|
              if row
                { "user" => row.fetch(:sub), "approve" => "requested", "reauthenticated" => !fields.empty?,
                  "auth_time" => row.fetch(:created_at).to_i, "amr" => ["pwd"] }
              end
            end
            # @type var logout: Udibo::OAuth2::AuthorizationServer::end_session_handler
            logout = lambda do |context|
              subject = context[:subject]
              next { refused: true } if subject && row && subject != row.fetch(:sub)

              @sessions.destroy(key) if key
              { headers: [cookie("udibo_dev", "", 0)] }
            end
            answer = AuthorizationServer.new(issuer: @issuer, clients: @clients, tokens: @tokens,
                                             **@settings, login: login, end_session: logout).call(request)
            return logout_page(request, answer) if uri.path == "/end_session"
            return authorization_error(answer) if uri.path == "/authorize" && answer.status == 400

            location = answer.header("location")
            if uri.path == "/authorize" && location && fields.empty?
              params = HttpBoundary.parameters(uri.query.to_s)
              result = HttpBoundary.parameters(URI.parse(location).query.to_s)
              return form(request.url) if result["error"] == "login_required" && params["prompt"] != "none"
            end
            Response.new(status: answer.status, headers: answer.headers + fields, body: answer.body)
          end

          def logout_page(request, answer)
            return Response.new(status: 303, headers: answer.headers) if answer.status == 302
            return answer unless answer.status == 204

            raw = request.method == "POST" ? request.body : URI.parse(request.url).query.to_s
            redirect = HttpBoundary.parameters(raw)["post_logout_redirect_uri"]
            invalid = !redirect.to_s.empty?
            title = invalid ? "Invalid logout request" : "Signed out"
            message = invalid ? "The requested redirect did not match a registered logout URI." : "The session has ended."
            headers = answer.headers.dup
            headers << ["content-type", "text/html; charset=utf-8"]
            Response.new(status: invalid ? 400 : 200, headers: headers,
                         body: "<!doctype html><title>#{title}</title><h1>#{title}</h1><p>#{message}</p>")
          end

          def authorization_error(answer)
            return answer unless JSON.parse(answer.body)["error"] == "unauthorized_client"

            Response.new(status: 400, headers: [["content-type", "text/html; charset=utf-8"], ["cache-control", "no-store"]],
                         body: "<!doctype html><title>Sign-in refused</title><p>redirect_uri not authorized</p>")
          end

          def authorize_post(request, post)
            return Response.new(status: 400) if URI.parse(request.url).query || post.key?("client_secret")

            location = "#{@issuer}/authorize?#{URI.encode_www_form(post)}"
            Response.new(status: 303, headers: [["location", location], %w[cache-control no-store]])
          end

          def sign_in(request, header)
            params = HttpBoundary.form(request, 65_536)
            value = Browser.cookie(header, "udibo_form")
            return unless value && !value.empty?

            form = @forms.take(Secret.new(value))
            return unless form && form[:created_at] + 600 > @clock.now && form[:url].matches?(request.url) &&
                          form[:csrf].matches?(params.fetch("csrf"))

            user = @users.get_authenticated(params.fetch("username"), params.fetch("password"))
            { sub: user.id, created_at: @clock.now, tokens: {} } if user
          end

          def form(url)
            key = Secret.new(SecureRandom.urlsafe_base64(32))
            csrf = Secret.new(SecureRandom.urlsafe_base64(32))
            @forms.set(key, { csrf: csrf, created_at: @clock.now, url: Secret.new(url) })
            # @type var headers: Udibo::OAuth2::headers
            headers = [cookie("udibo_form", key.expose, 600), ["content-type", "text/html; charset=utf-8"],
                       %w[cache-control no-store], %w[referrer-policy no-referrer],
                       ["content-security-policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"]]
            body = <<~HTML
              <!doctype html><html lang="en"><title>Development sign-in</title>
              <form method="post"><input type="hidden" name="csrf" value="#{csrf.expose}">
              <label>Username <input id="username" name="username" autocomplete="username"></label>
              <label>Password <input type="password" id="password" name="password" autocomplete="current-password"></label>
              <button id="sign-in">Sign in</button></form></html>
            HTML
            Response.new(status: 200, headers: headers, body: body)
          end
        end
        private_constant :Provider
      end
    end
  end
end
