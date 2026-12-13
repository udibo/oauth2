# frozen_string_literal: true

require_relative "test_helper"

class IdentityPolicyTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Identity = OAuth::Identity
  Policy = Identity::PasswordPolicy
  Check = Identity::BreachedPasswordValidator
  INPUT = OAuth::Secret.new("sample-value")

  def test_ruby_validators
    assert_raises(ArgumentError) { Policy.new(min_length: -1) }
    assert_raises(ArgumentError) { Policy.new(validators: [Object.new]) }
    assert_raises(ArgumentError) { Policy.new.check("raw") }
    assert_raises(TypeError) { Policy.new(validators: [->(_) { true }]).check(INPUT) }
    weak = Policy.new(max_length: 10, validators: [->(_) {}, ->(_) { "custom issue" }])

    assert_equal 2, weak.check(INPUT).fetch(:issues).length
    service = Identity::Service.new(users: Object.new, password_policy: weak)
    assert_raises(Identity::Error) { service.sign_up(profile: {}, password: INPUT) }

    broken = Policy.new(validators: [->(_) { raise IOError }])
    refusal = assert_raises(Identity::Error) { broken.check!(INPUT) }

    assert_instance_of IOError, refusal.cause
    assert_equal "weak_password", refusal.code
  end

  def test_captcha_adapter
    provider = Object.new
    def provider.verify(token, context)
      raise IOError if context[:offline]

      { success: token.matches?("sample-value"), score: 0.75 }
    end
    assert_raises(ArgumentError) { Identity.verify_captcha(provider: provider, token: nil, fail_open: "true") }
    assert_raises(ArgumentError) { Identity.verify_captcha(provider: false, token: nil) }
    refute Identity.verify_captcha(provider: nil, token: nil).fetch(:challenged)
    assert_equal :fail, Identity.verify_captcha(provider: provider, token: nil).fetch(:decision)
    assert_in_delta(0.75, Identity.verify_captcha(provider: provider, token: INPUT).fetch(:score))
    result = Identity.verify_captcha(provider: provider, token: INPUT, context: { offline: true }, fail_open: false)

    assert result.fetch(:degraded)
    assert_equal :fail, result.fetch(:decision)
  end

  def test_range_transport
    hash = OpenSSL::Digest::SHA1.hexdigest(INPUT.expose).upcase
    transport = lambda do |request, timeout:, max_bytes:|
      assert_equal 3, timeout
      assert_equal 1_048_576, max_bytes
      assert_equal "true", request.header("add-padding")
      assert_equal "https://range.example/#{hash[0, 5]}", request.url
      OAuth::Response.new(status: 200, body: "#{hash[5..]}:2\r\n")
    end
    options = { transport: transport, base_url: "https://range.example/" }

    assert Check.new(**options).call(INPUT)
    assert_nil Check.new(**options, threshold: 3).call(INPUT)
    assert_raises(ArgumentError) { Check.new(**options, timeout: -1) }
    assert_raises(ArgumentError) { Check.new(base_url: "http://range.example") }
    assert_raises(ArgumentError) { Check.new(**options).call("raw") }
    events = []
    check = Check.new(transport: ->(*, **) { raise IOError }, events: events.method(:push), fail_open: false)

    assert check.call(INPUT)
    assert_equal %i[failed_open type validator], events.first.keys.sort
  end
end
