# frozen_string_literal: true

require "time"

module Udibo
  module OAuth2
    module Testing
      # In-memory test double for applications using Udibo Identity.
      # Each instance owns its clients, grants, users and browser sessions.
      class FakeTenant
        User = Data.define(:id)
        Client = Data.define(:id, :grant_types, :token_endpoint_auth_method, :redirect_uris, :post_logout_redirect_uris,
                             :id_token_signed_response_alg, :access_token_format, :dpop_bound_access_tokens, :scopes,
                             :permissions)
        # Restrict token scopes to the fixture client's allowlist.
        class Policy < TokenPolicy
          def accepted_scope(client:, scope: nil, **)
            (scope.to_a - client.scopes).empty? ? :accept : :reject
          end
        end
        private_constant :User, :Client, :Policy

        # Start a fresh application fixture.
        # @example
        #   Udibo::OAuth2::Testing::FakeTenant.new
        def initialize(issuer: "https://tenant.example", clock: Clock.new)
          @issuer = issuer.dup.freeze
          @clock = clock
          @lock = Mutex.new
          @users = MemoryUserService.new
          @clients = MemoryClientService.new(users: @users)
          codes = MemoryAuthorizationCodeService.new(users: @users, clients: @clients, clock: clock)
          @tokens = MemoryTokenStore.new(users: @users, clients: @clients, clock: clock, codes: codes)
          @people = {}
          @organizations = {}
          @roles = {}
          @grants = []
          @removed = []
          @sessions = {}
          @bindings = {}
          @browsers = {}
          @redirects = []
          @server = AuthorizationServer.new(issuer: @issuer, clients: @clients, tokens: @tokens, users: @users,
                                            codes: codes, clock: clock, policy: Policy.new(clock: clock),
                                            authorization_code: true, refresh_token: true,
                                            client_credentials: true,
                                            signing_keys: [SigningKey.generate(algorithm: "ES256")],
                                            login: lambda { |_, _|
                                              { "user" => @current, "approve" => "requested" }
                                            },
                                            can_introspect: lambda { |client, token|
                                              client.id == token.client.id
                                            })
        end

        # Register an application and its callback addresses.
        # @example
        #   Udibo::OAuth2::Testing::FakeTenant.new.add_client(id: "app", redirect_uris: ["https://app.example/cb"])
        def add_client(id:, redirect_uris:, secret: nil)
          @lock.synchronize do
            register(id, secret, %w[authorization_code refresh_token], redirect_uris,
                     %w[openid email profile offline_access], [])
            @redirects.concat(redirect_uris)
            id
          end
        end

        # Register an application with an explicit machine scope allowlist.
        # @example
        #   Udibo::OAuth2::Testing::FakeTenant.new.add_machine_client(id: "worker", scopes: [], permissions: [])
        def add_machine_client(id:, scopes:, permissions:, secret: nil)
          @lock.synchronize do
            raise ArgumentError unless (scopes - %w[identity:organizations:read identity:organizations:write]).empty?

            register(id, secret, ["client_credentials"], [], scopes, permissions)
            id
          end
        end

        # Add a person and return their subject.
        # @example
        #   Udibo::OAuth2::Testing::FakeTenant.new.add_user(permissions: ["read"])
        def add_user(id: SecureRandom.uuid, permissions: [], email: nil, verified: true, password: true)
          @lock.synchronize do
            @users.add(User.new(id))
            @people[id] = { permissions: permissions.dup, email: email&.downcase || "#{id}@example.com",
                            verified: verified, password: password, metadata: {}, links: {} }
            id
          end
        end

        # Attach a linked sign-in method and return its id.
        # @example
        #   tenant = Udibo::OAuth2::Testing::FakeTenant.new
        #   tenant.link_account(tenant.add_user, provider: "github")
        def link_account(user, provider:, email: nil)
          @lock.synchronize do
            id = SecureRandom.uuid
            @people.fetch(user)[:links][id] = { id: id, email: email, provider: provider, displayName: provider,
                                                createdAt: timestamp }
            id
          end
        end

        # Create an empty organization.
        # @example
        #   Udibo::OAuth2::Testing::FakeTenant.new.add_organization(slug: "acme")
        def add_organization(slug:, id: SecureRandom.uuid, name: slug)
          @lock.synchronize { create_org(id, slug, name) }
        end

        # Give a person the member tier and organization-specific permissions.
        # @example
        #   tenant = Udibo::OAuth2::Testing::FakeTenant.new
        #   tenant.add_member(tenant.add_organization(slug: "lab"), tenant.add_user)
        def add_member(org, user, permissions: [])
          @lock.synchronize do
            @people.fetch(user)
            group = @organizations.fetch(org)
            group[:permissions][user] = permissions.dup
            assign(group, user, "member")
            nil
          end
        end

        # End a membership and its role assignments.
        # @example
        #   tenant = Udibo::OAuth2::Testing::FakeTenant.new
        #   tenant.remove_member(tenant.add_organization(slug: "lab"), tenant.add_user)
        def remove_member(org, user)
          @lock.synchronize do
            group = @organizations.fetch(org)
            group[:members].delete_if { |_, row| row[:user] == user }
            clear_member(group, user)
            nil
          end
        end

        # Define an assignable application role, returning its id.
        # @example
        #   Udibo::OAuth2::Testing::FakeTenant.new.define_role(slug: "writer", permissions: ["write"])
        def define_role(slug:, permissions:)
          @lock.synchronize do
            id = SecureRandom.uuid
            @roles[id] = { id: id, slug: slug, name: slug, permissions: permissions.dup }
            id
          end
        end

        # Remove a permission from effective grants without changing their definitions.
        # @example
        #   Udibo::OAuth2::Testing::FakeTenant.new.deregister_permission("legacy")
        def deregister_permission(key)
          @lock.synchronize { @removed << key }
          nil
        end

        # Give a person or organization permissions on a resource instance.
        # @example
        #   tenant = Udibo::OAuth2::Testing::FakeTenant.new
        #   person = {"type"=>"user","id"=>tenant.add_user}
        #   tenant.grant(resource: {"type"=>"doc","id"=>"1"}, subject: person, permissions: ["read"])
        def grant(resource:, subject:, permissions:)
          @lock.synchronize do
            id = SecureRandom.uuid
            @grants << { resource: resource.dup, subject: subject.dup, permissions: permissions.dup, id: id,
                         role: SecureRandom.uuid }
            id
          end
        end

        # Issue a wrapped access token directly for a registered test account.
        # No refresh token is created. A sole membership selects its organization.
        # @example
        #   tenant = Udibo::OAuth2::Testing::FakeTenant.new
        #   tenant.add_client(id: "app", redirect_uris: ["https://app.example/cb"])
        #   tenant.issue_access_token(client_id: "app", user_id: tenant.add_user)
        def issue_access_token(client_id:, user_id:, organization_id: nil, scope: "openid")
          @lock.synchronize do
            client = @clients.get(client_id) || raise(ArgumentError, "unknown client")
            user = @users.get(user_id) || raise(ArgumentError, "unknown user")
            groups = memberships(user_id)
            organization_id ||= groups.first if groups.one?
            token = Grant.new(clock: @clock).generate_token(client: client, user: user, scope: Scope.parse(scope))
            @tokens.save(token)
            sid = SecureRandom.uuid
            @sessions[sid] = { user: user_id, created: timestamp }
            @bindings[digest(token.access_token.expose)] = { sid: sid, org: organization_id }
            token.access_token
          end
        end

        # Select the person for the next authorization in a fresh browser.
        # @example
        #   tenant = Udibo::OAuth2::Testing::FakeTenant.new
        #   tenant.sign_in_as(tenant.add_user)
        def sign_in_as(user, organization: nil)
          @lock.synchronize do
            @people.fetch(user)
            @choice = [user, organization]
            nil
          end
        end

        # Answer an application request without reaching the network. Supply
        # this fixture as the transport for DirectClient or check_permissions.
        # @example
        #   tenant = Udibo::OAuth2::Testing::FakeTenant.new
        #   tenant.call(Udibo::OAuth2::Request.new(method: "GET", url: "https://tenant.example/api/memberships"))
        def call(request, timeout: 10, max_bytes: 65_536)
          raise ArgumentError unless timeout.positive?

          answer = dispatch(request)
          raise ResponseTooLarge if answer.body.bytesize > max_bytes

          answer
        end

        private

        def dispatch(request)
          return Response.new(status: 404) unless request.url.start_with?("#{@issuer}/")

          @lock.synchronize do
            uri = URI.parse(request.url)
            if uri.path.to_s.start_with?("/.well-known/", "/api/oauth2/")
              oauth(request, uri)
            else
              api(request, uri)
            end
          end
        rescue JSON::JSONError, ArgumentError, Error, URI::InvalidURIError
          Response.new(status: 400)
        end

        def timestamp
          @clock.now.getutc.iso8601
        end

        def register(id, secret, grants, redirects, scopes, permissions)
          @clients.add(Client.new(id, grants, secret ? "client_secret_basic" : "none", redirects.dup, Array.new(0), nil,
                                  "opaque",
                                  false, scopes.dup, permissions.dup), secret: secret)
        end

        def digest(value)
          OpenSSL::Digest::SHA256.hexdigest(value)
        end

        def json(data, status = 200)
          HttpBoundary.json(data, status: status)
        end

        def oauth(request, uri)
          path = uri.path.to_s.delete_prefix("/api/oauth2")
          target = Request.new(method: request.method, url: request.url.sub("#{@issuer}/api/oauth2/", "#{@issuer}/"),
                               headers: request.headers, body: request.body)
          if path.start_with?("/.well-known/")
            discovery = @server.call(target)
            return discovery unless discovery.status == 200

            data = JSON.parse(discovery.body)
            data.each do |key, url|
              next unless key.end_with?("_endpoint", "_uri") && url.is_a?(String) && url.start_with?("#{@issuer}/")

              data[key] = url.sub(@issuer, "#{@issuer}/api/oauth2")
            end
            return json(data)
          end
          return authorize(target, uri) if path == "/authorize"

          if path == "/userinfo"
            bearer = target.header("authorization").to_s[/\ABearer (\S+)\z/i, 1]
            context = @bindings[digest(bearer.to_s)]
            return Response.new(status: 401) unless context && @sessions.key?(context[:sid])
          end
          return @server.call(target) unless %w[/token /introspect /revoke].include?(path)

          params = HttpBoundary.parameters(request.body)
          raw = if path == "/token"
                  case params["grant_type"]
                  when "refresh_token" then params["refresh_token"]
                  when "authorization_code" then params["code"]
                  end
                else
                  params["token"]
                end
          live = path == "/revoke" && raw && (@tokens.get_token(raw.to_s) || @tokens.get_refresh_token(raw.to_s))
          binding = @bindings[digest(raw.to_s)]
          if path == "/token"
            if params["organization_id"] && params["grant_type"] != "refresh_token"
              return json({ error: "invalid_request" },
                          400)
            end
            return json({ error: "invalid_grant" }, 400) if binding && !@sessions.key?(binding[:sid])
          end
          answer = @server.call(target)
          return answer unless answer.status == 200

          case path
          when "/token"
            data = JSON.parse(answer.body)
            if binding
              %w[access_token refresh_token].each { |key| @bindings[digest(data[key])] = binding if data[key] }
            end
          when "/introspect"
            data = JSON.parse(answer.body)
            return json({ active: false }) if binding && !@sessions.key?(binding[:sid])
            return json(data.merge(claims(data["sub"], binding))) if data["active"]
          when "/revoke"
            if live && binding && !@tokens.get_token(raw.to_s) && !@tokens.get_refresh_token(raw.to_s)
              @sessions.delete(binding[:sid])
            end
          end
          answer
        end

        def authorize(target, uri)
          cookie = target.header("cookie").to_s[/\btenant=([a-f0-9]+)/, 1]
          previous = @browsers[digest(cookie.to_s)]
          if previous && @sessions.key?(previous)
            @current = @sessions.fetch(previous)[:user]
            org = HttpBoundary.parameters(uri.query.to_s)["organization"]
          else
            @current, org = @choice
            @choice = nil
          end
          return Response.new(status: 401) unless @current

          groups = memberships(@current.to_s)
          org ||= groups.first if groups.one?
          return Response.new(status: 403) if org && !groups.include?(org)

          answer = @server.call(target)
          location = answer.header("location")
          code = location && HttpBoundary.parameters(URI.parse(location).query.to_s)["code"]
          return answer unless code

          @sessions.delete(previous)
          sid = SecureRandom.uuid
          @sessions[sid] = { user: @current, created: timestamp }
          @bindings[digest(code)] = { sid: sid, org: org }
          browser = SecureRandom.hex(32)
          @browsers[digest(browser)] = sid
          fields = answer.headers.dup
          fields << ["set-cookie", "tenant=#{browser}; Path=/; Secure; HttpOnly; SameSite=Lax"]
          Response.new(status: answer.status, headers: fields, body: answer.body)
        ensure
          @current = nil
        end

        def claims(user, binding)
          org = binding && binding[:org]
          org = nil unless user && org && memberships(user).include?(org)
          { org_id: org, permissions: permissions(user, org) }.compact
        end

        def api(request, uri)
          bearer = request.header("authorization").to_s[/\ABearer (\S+)\z/i, 1]
          token = bearer && @tokens.get_token(bearer)
          unless token && request.values("authorization").one? && (expires = token.access_token_expires_at) &&
                 expires > @clock.now
            return Response.new(status: 401)
          end
          return resources(token, uri) if uri.path == "/api/resource-grants" && request.method == "GET"
          return json({ reason: "machine_token" }, 403) unless token.user

          binding = @bindings.fetch(digest(bearer.to_s))
          return Response.new(status: 401) unless @sessions.key?(binding[:sid])

          user = token.user.id
          body = if request.body.empty?
                   Hash.new(nil)
                 else
                   JSON.parse(request.body, object_class: UniqueMembers,
                                            allow_duplicate_key: false)
                 end
          return Response.new(status: 400) unless body.is_a?(Hash)

          case uri.path
          when "/api/check", "/api/check/batch"
            return check(user, binding, body, uri.path.to_s.end_with?("/batch")) if request.method == "POST"
          when "/api/memberships"
            return list_memberships(user) if request.method == "GET"
          when %r{\A/api/account(?:/|\z)}
            return account(user, binding[:sid], request.method, uri.path.to_s.delete_prefix("/api/account"), body)
          else
            return organization(user, request.method, uri, body)
          end
          Response.new(status: 405)
        end
      end
    end
  end
end

require_relative "tenant_access"
require_relative "tenant_organizations"
