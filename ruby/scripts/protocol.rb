# frozen_string_literal: true

require "yaml"
require "json"

defaults = YAML.safe_load_file("../spec/defaults.yaml").fetch("defaults").to_h { |row| row.values_at("name", "value") }
endpoints = YAML.safe_load_file("../spec/endpoints.yaml").fetch("endpoints").to_h do |row|
  [row.fetch("key"), row.except("key")]
end
metadata = YAML.safe_load_file("../spec/metadata.yaml")
errors = YAML.safe_load_file("../spec/errors.yaml").fetch("errors")
bff = YAML.safe_load_file("../spec/bff.yaml").fetch("defaults").to_h { |row| row.values_at("name", "value") }
data = { bff: bff, defaults: defaults, endpoints: endpoints, grant_order: metadata.fetch("grant_type_order"),
         fields: metadata.fetch("fields").map { |row| row.except("source") },
         bearer_errors: errors.filter_map { |row| row.fetch("code") if row["bearer_challenge"] },
         dpop_errors: errors.filter_map { |row| row.fetch("code") if row["dpop_challenge"] } }
path = "udibo-oauth2/lib/udibo/oauth2/protocol.json"
content = "#{JSON.pretty_generate(data)}\n"
if ARGV.include?("--check")
  abort "Regenerate with ruby scripts/protocol.rb" unless File.read(path) == content
else
  File.write(path, content)
end
