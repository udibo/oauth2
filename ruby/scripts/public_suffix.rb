# frozen_string_literal: true

require "json"

source = File.read("../typescript/src/server/public-suffix/rules.ts")
info = source.scan(/^  (source|retrieved|sha256|ruleCount): (.+),$/).to_h.transform_values { |v| JSON.parse(v) }
literal = source.split("export const PUBLIC_SUFFIX_RULES =", 2).fetch(1).strip.delete_suffix(";")
rules = JSON.parse(literal).split("\n")
abort "Invalid suffix snapshot" unless info.size == 4 && rules.uniq.size == info.fetch("ruleCount") &&
                                       rules.all? { |rule| /\A!?(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*\z/.match?(rule) }
target = "udibo-oauth2/lib/udibo/oauth2/public_suffix.json"
content = "#{JSON.generate({ info: info, rules: rules })}\n"
if ARGV.include?("--check")
  abort "Run ruby scripts/public_suffix.rb" unless File.read(target) == content
else
  File.write(target, content)
end
