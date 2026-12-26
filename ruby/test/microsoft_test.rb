# frozen_string_literal: true

require_relative "test_helper"

class MicrosoftTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Identity = OAuth::Identity
  AUTHORITY = "https://login.microsoftonline.com/common/v2.0"
  CALLBACK = "https://app.example/callback"

  def setup
    @cache = OAuth::MemoryDiscoveryCache.new
    @document = { "issuer" => "https://login.microsoftonline.com/{tenantid}/v2.0",
                  "authorization_endpoint" => "https://example.org/auth",
                  "token_endpoint" => "https://example.org/token", "jwks_uri" => "https://example.org/keys" }
    @flow = Identity::ExternalAuthFlow.new(provider: "microsoft", audience: "common", client_id: "app",
                                           client_secret: OAuth::Secret.new("test"), discovery_cache: @cache,
                                           transport: method(:unexpected_request))
  end

  def test_template_is_scoped_to_microsoft
    @cache.resolve("#{AUTHORITY}#microsoft") { @document }
    generic = Identity::ExternalAuthFlow.new(provider: "oidc", client_id: "app", issuer: AUTHORITY,
                                             discovery_cache: @cache, transport: method(:unexpected_request))

    assert @flow.start(redirect_uri: CALLBACK).key?(:transient)
    loaded = false
    @cache.resolve(AUTHORITY) do
      loaded = true
      @document
    end

    assert loaded
    assert_raises(Identity::ExternalError) { generic.start(redirect_uri: CALLBACK) }
  end

  def test_microsoft_revalidates_cached_issuer
    @cache.resolve("#{AUTHORITY}#microsoft") { @document.merge("issuer" => AUTHORITY) }

    assert_raises(Identity::ExternalError) { @flow.start(redirect_uri: CALLBACK) }
  end

  private

  def unexpected_request(*)
    flunk "Unexpected network request"
  end
end
