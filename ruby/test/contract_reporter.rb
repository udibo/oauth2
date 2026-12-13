# frozen_string_literal: true

require "yaml"

# Only passed tests count. An unexecuted registration cannot close a gap.
class ContractReporter < Minitest::AbstractReporter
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
    pending = YAML.safe_load_file("../conformance/contracts/untested/ruby.yaml").fetch("ids")
    unknown = (@passed | pending) - expected
    missing = expected - @passed - pending
    stale = @passed & pending
    duplicates = (@passed + pending).tally.select { |_, count| count > 1 }.keys
    warn "Ruby store contracts: #{@passed.size} passed, #{pending.size} pending, #{expected.size} total"
    @issues = { unknown: unknown, missing: missing, stale: stale, duplicate: duplicates }.reject { |_, ids| ids.empty? }
    warn @issues.inspect unless @issues.empty?
  end

  def passed?
    @issues&.empty?
  end
end

Minitest.register_plugin ContractReporter
