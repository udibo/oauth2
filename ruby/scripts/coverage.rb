# frozen_string_literal: true

require "json"

floors = JSON.parse(File.read("coverage-floors.json"))
report = JSON.parse(File.read("coverage/coverage.json")).fetch("coverage")
counts = Hash.new { |hash, key| hash[key] = [] }
failures = []
Dir["udibo-*/lib/**/*.rb"].each do |file|
  lines = report.fetch(File.expand_path(file)).fetch("lines").compact
  abort "No executable lines for #{file}" if lines.empty?
  failures << file if lines.count(&:positive?) * 100 < lines.size * floors.fetch("file")
  counts[file.split("/").first].concat(lines)
  counts["total"].concat(lines)
end
puts "|Package|Lines|Floor|", "|---|---:|---:|"
floors.except("file").each do |name, floor|
  lines = counts.fetch(name)
  percent = 100.0 * lines.count(&:positive?) / lines.size
  puts "|#{name}|#{percent.round(2)}%|#{floor}%|"
  failures << name if percent < floor
end
abort "Coverage below floor for #{failures.join(', ')}" unless failures.empty?
