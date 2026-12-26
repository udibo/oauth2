# frozen_string_literal: true

require_relative "test_helper"
require_relative "../scripts/release"

class ReleaseTest < Minitest::Test
  def test_install_examples
    other = "gem install other-udibo-oauth2 -v 0.2.0"
    sample = 'gem "udibo-oauth2-testing", "0.1.0"; gem "other", "0.1.0"'

    assert_equal other, Release.docs_at_version(other, "0.4.1")
    assert_equal sample.sub("0.1.0", "0.4.1"), Release.docs_at_version(sample, "0.4.1")
    assert_equal "gem install udibo-oauth2 -v 0.4.1",
                 Release.docs_at_version("gem install udibo-oauth2 -v 0.2.0", "0.4.1")
  end

  def test_release_rules
    assert_nil Release.next_version("0.2.1", "0.2.1", ["docs: samples"])
    %w[fix perf revert chore(deps)].each do |kind|
      assert_equal "0.2.2", Release.next_version("0.2.1", "0.2.1", ["#{kind}: update"])
    end
    assert_equal "0.1.0", Release.next_version("0.0.0", "0.0.0", ["feat(ruby): implement"])
    assert_equal "0.3.0", Release.next_version("0.2.1", "0.2.1", ["fix!: update"])
    assert_equal "0.4.0", Release.next_version("0.2.1", "0.4.0", ["feat: update"])
  end
end
