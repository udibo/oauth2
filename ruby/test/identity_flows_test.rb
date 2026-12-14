# frozen_string_literal: true

require_relative "test_helper"

class IdentityFlowsTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Identity = OAuth::Identity

  def test_link_snapshot_and_atomic_claim
    service = Identity::TokenFlowService.new
    names = [+"before"]
    issued = service.create(purpose: "invite", subject: "member", data: { "names" => names }, ttl_ms: 60_000)
    names.first.clear
    workers = Array.new(8) { Thread.new { service.consume(purpose: "invite", token: issued.fetch(:token)) } }
    winners = workers.filter_map(&:value)

    assert_equal 1, winners.size
    assert_equal ["before"], winners.first.dig(:data, "names")
    assert_predicate winners.first.dig(:data, "names"), :frozen?
  end

  def test_delivery_block_cannot_revoke_a_newer_code
    service = Identity::EmailOtpService.new
    options = { email: "test@example.org", purpose: "signin" }
    delivered = Queue.new

    assert_raises(ArgumentError) { service.request(**options) }
    assert_raises(ArgumentError) { Identity::EmailOtpService.new(log_only: "no") }
    assert_raises(IOError) do
      service.request(**options) do
        service.request(**options) { |code, _, _| delivered << code }
        raise IOError, "earlier delivery failed"
      end
    end
    code = delivered.pop(true)
    workers = Array.new(4) { Thread.new { service.verify(**options, code: code).fetch(:status) } }

    assert_equal 1, workers.map(&:value).count("success")
  end

  def test_invalid_link_options
    options = { purpose: "invite", subject: "member", ttl_ms: 60_000 }
    service = Identity::TokenFlowService.new

    [{ purpose: :invite }, { ttl_ms: 0 }, { invalidate_existing: "false" }, { data: [] }].each do |invalid|
      assert_raises(ArgumentError) { service.create(**options, **invalid) }
    end
  end
end
