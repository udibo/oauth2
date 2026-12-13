# frozen_string_literal: true

require_relative "test_helper"
require "udibo/oauth2/identity"

class ExternalStateTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Identity = OAuth::Identity

  def test_json_storage_rejects_implicit_ruby_conversions
    flow = Identity::ExternalAuthFlow.new(provider: "github", client_id: "app")
    input = flow.start(redirect_uri: "https://app.example/callback").fetch(:transient)
    stored = flow.stored_transient(input)

    assert_raises(ArgumentError) { flow.stored_transient(input.to_json) }
    assert_raises(ArgumentError) { flow.restore_transient(stored.transform_keys(&:to_sym)) }
    assert_raises(ArgumentError) { flow.restore_transient(stored.merge("codeVerifier" => input)) }
    assert_raises(Identity::ExternalError) do
      flow.restore_transient(stored.merge("codeVerifier" => OAuth::Secret::REDACTED))
    end

    restored = flow.restore_transient(JSON.parse(JSON.generate(stored)))

    assert_equal OAuth::Secret::REDACTED, restored.inspect
    assert input.matches?(restored.expose)
  end
end
