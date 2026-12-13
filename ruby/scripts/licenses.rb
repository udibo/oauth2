# frozen_string_literal: true

allowlist = File.read("../rust/deny.toml").match(/^allow = \[([^\]]+)\]/)[1].scan(/"([^"]+)"/).flatten
pending = Gem.loaded_specs.values.select { |spec| spec.name.start_with?("udibo-") }
pending.concat(%w[bcrypt argon2 puma].map { |name| Gem.loaded_specs.fetch(name) })
seen = Set.new
until pending.empty?
  spec = pending.pop
  next unless seen.add?(spec.name)

  abort "Review #{spec.full_name} licenses #{spec.licenses}" unless spec.licenses.intersect?(allowlist)

  spec.runtime_dependencies.each { |dep| pending << Gem.loaded_specs.fetch(dep.name) }
end
