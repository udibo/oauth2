# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # Shared checks for application test doubles.
      module Contracts
        # Run the shared tenant suite against a fresh application test double.
        # Give the path to a trusted oauth2 checkout with TypeScript dependencies
        # installed. The optional factory receives the fixture issuer. The runner
        # needs Puma and Node only when the returned case executes.
        # @example
        #   Udibo::OAuth2::Testing::Contracts.tenant(checkout: Dir.pwd).keys
        def self.tenant(checkout:, &factory)
          root = File.expand_path(checkout)
          { "tenant" => lambda do
            issuer = TenantFixture::ISSUER
            tenant = factory ? yield(issuer) : FakeTenant.new(issuer: issuer)
            TenantFixture.new(tenant).run(root)
          end }
        end

        # The control endpoint only accepts a per-run secret on loopback.
        class TenantFixture
          def run(root)
            begin
              require "puma"
            rescue LoadError
              raise LoadError, "install the puma gem to run the tenant contract"
            end
            runner = File.join(root, "typescript/node_modules/.bin/vitest")
            raise ArgumentError, "install the checkout TypeScript dependencies" unless File.executable?(runner)

            server = Puma::Server.new(->(env) { call(env) })
            listener = server.add_tcp_listener("127.0.0.1", 0)
            server.run
            env = environment(listener.local_address.ip_port)
            directory = File.join(root, "ruby/conformance")
            unless system(env, runner, "run", "--config", "tenant-vitest.config.mjs", chdir: directory)
              raise "tenant contract failed"
            end

            true
          ensure
            server&.stop(true)
            listener&.close
          end

          ISSUER = "https://tenant.example"
          REDIRECT = "https://app.example/callback"

          def initialize(tenant)
            @key = Secret.new(SecureRandom.hex)
            @secret = Secret.new(SecureRandom.hex)
            @tenant = tenant
            @tenant.add_client(id: "contract-app", secret: @secret, redirect_uris: [REDIRECT])
          end

          def environment(port)
            { "TENANT_ISSUER" => ISSUER, "TENANT_REDIRECT" => REDIRECT, "TENANT_CLIENT_ID" => "contract-app",
              "TENANT_CLIENT_SECRET" => @secret.expose, "TENANT_FIXTURE_KEY" => @key.expose,
              "TENANT_FIXTURE_URL" => "http://127.0.0.1:#{port}" }
          end

          def call(env)
            request = Rack.request(env, origin: ISSUER)
            return Rack.response(@tenant.call(request)) unless env["PATH_INFO"] == "/_fixture"
            unless request.method == "POST" && @key.matches?(env["HTTP_X_FIXTURE_KEY"].to_s)
              return Rack.response(Response.new(status: 403))
            end

            [200, { "content-type" => "application/json" }, [JSON.generate(seed(JSON.parse(request.body)))]]
          rescue StandardError
            Rack.response(Response.new(status: 500))
          end

          private

          def seed(row)
            id, user, org, permissions = row.values_at("id", "user", "org", "permissions")
            case row.fetch("op")
            when "user"
              @tenant.add_user(id: id, permissions: permissions, email: row["email"],
                               verified: row.fetch("emailVerified", true), password: row.fetch("password", true))
            when "link" then @tenant.link_account(user, provider: row.fetch("provider"), email: row["email"])
            when "org" then @tenant.add_organization(id: id, slug: row.fetch("slug"))
            when "member" then @tenant.add_member(org, user, permissions: permissions)
            when "remove" then @tenant.remove_member(org, user)
            when "role" then @tenant.define_role(slug: row.fetch("slug"), permissions: permissions)
            when "deregister" then @tenant.deregister_permission(id)
            when "grant"
              grant = row.fetch("grant")
              @tenant.grant(subject: grant.fetch("subject"), resource: grant.fetch("resource"),
                            permissions: grant.fetch("permissions"))
            when "machine"
              @tenant.add_machine_client(id: id, secret: row["secret"] && Secret.new(row["secret"]),
                                         scopes: row.fetch("scopes"), permissions: permissions)
            when "choose" then @tenant.sign_in_as(user, organization: org)
            else raise ArgumentError
            end
          end
        end
        private_constant :TenantFixture
      end
    end
  end
end
