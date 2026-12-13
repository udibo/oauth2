# frozen_string_literal: true

require "yaml"
require "json"

spec = YAML.safe_load_file("../spec/errors.yaml")
headers = spec.fetch("responses").values.flat_map { |item| item.fetch("headers").map { |h| h.fetch("name").downcase } }.uniq
errors = spec.fetch("errors").to_h do |record|
  data = record.slice("status", "title", "default_description")
  data["headers"] = headers | record.fetch("headers", []).map(&:downcase)
  [record.fetch("code"), data]
end
content = "#{JSON.pretty_generate(errors)}\n"
target = "udibo-oauth2/lib/udibo/oauth2/errors.json"
if ARGV.include?("--check")
  abort "Regenerate errors.json with ruby scripts/error_catalog.rb" unless File.read(target) == content
else
  File.write(target, content)
end
