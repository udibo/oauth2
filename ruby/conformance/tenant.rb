# frozen_string_literal: true

require "udibo/oauth2/testing"

# Loopback bridge to the shared tenant contract. Seed operations require a per-run key.
class TenantFixture
  OAuth = Udibo::OAuth2
  ISSUER = "https://tenant.example"
  REDIRECT = "https://app.example/callback"

  def initialize
    @key = OAuth::Secret.new(SecureRandom.hex)
    @secret = OAuth::Secret.new(SecureRandom.hex)
    @tenant = OAuth::Testing::FakeTenant.new(issuer: ISSUER)
    @tenant.add_client(id: "contract-app", secret: @secret, redirect_uris: [REDIRECT])
  end

  def environment(port)
    { "TENANT_ISSUER" => ISSUER, "TENANT_REDIRECT" => REDIRECT, "TENANT_CLIENT_ID" => "contract-app",
      "TENANT_CLIENT_SECRET" => @secret.expose, "TENANT_FIXTURE_KEY" => @key.expose,
      "TENANT_FIXTURE_URL" => "http://127.0.0.1:#{port}" }
  end

  def call(env)
    request = OAuth::Rack.request(env, origin: ISSUER)
    return OAuth::Rack.response(@tenant.call(request)) unless env["PATH_INFO"] == "/_fixture"
    return [403, {}, []] unless request.method == "POST" && @key.matches?(env["HTTP_X_FIXTURE_KEY"].to_s)

    [200, { "content-type" => "application/json" }, [JSON.generate(seed(JSON.parse(request.body)))]]
  rescue StandardError => e
    warn "#{e.class} #{e.backtrace.first(3).join(' ')}"
    [500, {}, []]
  end

  private

  def seed(row)
    id, user, org, permissions = row.values_at("id", "user", "org", "permissions")
    case row.fetch("op")
    when "user"
      @tenant.add_user(id: id, permissions: permissions, email: row["email"], verified: row.fetch("emailVerified", true),
                       password: row.fetch("password", true))
    when "link" then @tenant.link_account(user, provider: row.fetch("provider"), email: row["email"])
    when "org" then @tenant.add_organization(id: id, slug: row.fetch("slug"))
    when "member" then @tenant.add_member(org, user, permissions: permissions)
    when "remove" then @tenant.remove_member(org, user)
    when "role" then @tenant.define_role(slug: row.fetch("slug"), permissions: permissions)
    when "deregister" then @tenant.deregister_permission(id)
    when "grant" then @tenant.grant(**row.fetch("grant").transform_keys(&:to_sym))
    when "machine"
      @tenant.add_machine_client(id: id, secret: row["secret"] && OAuth::Secret.new(row["secret"]),
                                 scopes: row.fetch("scopes"), permissions: permissions)
    when "choose" then @tenant.sign_in_as(user, organization: org)
    else raise ArgumentError
    end
  end
end
