# frozen_string_literal: true

require "yaml"

# Only passed tests count. An unexecuted registration cannot close a gap.
class ContractReporter < Minitest::AbstractReporter
  # These tags name opt-outs, never successful tests. Refuse any other
  # exclusion and require the stronger contract cases to have passed.
  OPT_OUTS = %w[
    [contract:token-store/revokecode/revokecode-ignores-presenting-client-any]
    [contract:token-store/revokecode/revokecode-ignores-presented-verifier-replay]
    [contract:code-exchange/revokecode-ignores-presented-verifier-replay]
    [contract:code-exchange/independent-handles-not-covered]
    [contract:device-code-exchange/independent-handles-not-covered]
    [contract:token-rotation/independent-handles-not-covered]
    [contract:discovery-cache/loads-not-coalesced-overlapping-callers]
    [contract:auth-request-storage/take-not-implemented-two-callbacks]
    [contract:auth-request-storage/independent-handles-not-covered]
  ].map { |tag| tag.delete_prefix("[contract:").delete_suffix("]") }.freeze

  def self.minitest_plugin_init(_options)
    Minitest.reporter << new
  end

  def initialize
    super
    @passed = []
  end

  def record(result)
    id = result.name[/\[contract:([^\]]+)\]/, 1]
    @passed << id if id && result.passed?
  end

  def report
    suites = Dir["../conformance/contracts/*.yaml"]
    expected = suites.flat_map { |path| YAML.safe_load_file(path).fetch("cases").map { |row| row.fetch("id") } }
    ledger = YAML.safe_load_file("../conformance/contracts/untested/ruby.yaml")
    pending = ledger.fetch("ids")
    exclusions = ledger.fetch("inapplicable")
    guarded = exclusions.map { |entry| entry.fetch("id") }
    unjustified = exclusions.filter_map do |entry|
      checks = entry.fetch("requires")
      entry.fetch("id") if entry.fetch("reason").strip.empty? || checks.empty? || !(checks - @passed).empty?
    end
    recorded = @passed + pending + guarded
    warn "Ruby store contracts: #{@passed.size} passed, #{guarded.size} guarded opt-outs, " \
         "#{pending.size} pending, #{expected.size} total"
    @issues = {
      unknown: recorded - expected, missing: expected - recorded,
      duplicate: recorded.tally.select { |_, count| count > 1 }.keys,
      unsupported: guarded - OPT_OUTS, stale: OPT_OUTS - guarded, unjustified: unjustified, pending: pending
    }.reject { |_, ids| ids.empty? }
    warn @issues.inspect unless @issues.empty?
  end

  def passed?
    @issues&.empty?
  end
end

Minitest.register_plugin ContractReporter
