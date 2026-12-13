# frozen_string_literal: true

require_relative "test_helper"

class IdentityHelpersTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Identity = OAuth::Identity

  def test_lookup_callbacks
    lookup = Identity.identifier_resolver(username: ->(name) { [:username, name] },
                                          phone: ->(number) { [:phone, number] },
                                          email: ->(email) { [:email, email] })

    assert_equal [:username, "sam"], lookup.call(" sam ")
    assert_nil Identity.identifier_resolver.call("sam")
    assert_raises(ArgumentError) { Identity.generate_salt(bytes: 0) }
  end

  def test_url_encoding_and_redaction
    token = OAuth::Secret.new("example+a/b")
    base = "https://app.example"
    %i[verification_url reset_url unlock_url sign_in_url].each do |name|
      link = Identity.public_send(name, base, token)

      assert_instance_of OAuth::Secret, link
      assert_equal "[REDACTED]", link.inspect
      pairs = URI.decode_www_form(URI.parse(link.expose).query)

      assert token.matches?(pairs.to_h.fetch("token"))
    end
    assert_raises(ArgumentError) { Identity.token_url(base, token, path: "//other.example") }
    assert_raises(ArgumentError) { Identity.token_url("file:///tmp", token, path: "/") }
  end

  def test_session_adapters
    service = Object.new
    def service.list_by_user(_id) = []

    assert Identity.supports_session_listing?(service)
    time = Time.at(42).getlocal("+09:00")

    assert Identity.recently_authenticated?(time, now: time.utc, max_age: 1)
    refute Identity.recently_authenticated?(nil, now: time, max_age: 1)
  end

  def test_nonce_snapshot
    pair = Identity.create_sign_in_link_binding

    assert_predicate pair, :frozen?
    assert_instance_of OAuth::Secret, pair.fetch(:nonce)
    assert_same pair.fetch(:nonce), Identity.create_sign_in_link_binding(nonce: pair.fetch(:nonce)).fetch(:nonce)
    assert Identity.verify_sign_in_link_binding?(**pair)
  end
end
