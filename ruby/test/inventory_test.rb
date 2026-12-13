# frozen_string_literal: true

require_relative "test_helper"
require "yaml"

class InventoryTest < Minitest::Test
  def test_skill
    path = "skills/udibo-oauth2-ruby/SKILL.md"
    text = File.read(path)
    version = File.read("VERSION").strip

    assert_equal version, YAML.safe_load(text).fetch("version")
    assert_includes text, "`#{version}`"
    text.scan(/\]\(([^)]+)\)/).flatten.each do |link|
      assert_path_exists File.expand_path(link, File.dirname(path))
    end
  end

  def test_inventory
    files = Dir["../spec/*.yaml", "../conformance/vectors/*.json"].map { |path| path.delete_prefix("../") }
    listed = File.read("VECTORS.md").scan(/^- (?:Replayed|Pending) `([^`]+)`$/).flatten

    assert_equal files.sort, listed.sort
  end

  def test_text_rules
    rules = YAML.safe_load_file("../spec/text.yaml").fetch("rules")
    vectors = JSON.parse(File.read("../conformance/vectors/text.json"))
    sections = rules.filter_map { |rule| rule["vector"] }.uniq

    assert_equal (vectors.keys - ["description"] + ["basic-auth.json"]).sort, sections.sort
  end
end
