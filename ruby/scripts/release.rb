# frozen_string_literal: true

require "open3"

# Plan releases only for changes to files in the gem.
module Release
  module_function

  def next_version(previous, current, commits)
    return current if Gem::Version.new(current) > Gem::Version.new(previous)

    raise "version decreased" unless current == previous

    major, minor, patch = previous.split(".").map(&:to_i)
    breaking = commits.any? { |msg| msg.match?(/\A\w+(?:\([^)]+\))?!:|^BREAKING[ -]CHANGE:/) }
    return "#{major + 1}.0.0" if breaking && major.positive?
    return "#{major}.#{minor + 1}.0" if breaking || commits.any? { |msg| msg.match?(/\Afeat(?:\([^)]+\))?:/) }
    return unless commits.any? { |msg| msg.match?(/\A(?:(?:fix|perf|revert)(?:\([^)]+\))?|\w+\(deps[^)]*\)):/) }

    "#{major}.#{minor}.#{patch + 1}"
  end

  def git(*)
    data, status = Open3.capture2("git", *)
    raise "git failed" unless status.success?

    data.strip
  end

  def docs_at_version(source, version)
    name = /udibo-oauth2(?:-(?:testing|rails|identity))?/
    prefix = /(?:gem ["']#{name}["'],\s*["'](?:=\s*)?|(?<![\w-])#{name} (?:-v|--version) )/
    source.gsub(/(#{prefix})\d+\.\d+\.\d+(?![\w.+-])/) { "#{Regexp.last_match(1)}#{version}" }
  end

  def update_docs(version)
    paths = git("ls-files", "-z", "--", "README.md", "docs/*.md", "udibo-*/README.md")
    changes = {}
    paths.split("\0").each do |path|
      before = File.read(path)
      after = docs_at_version(before, version)
      next if before == after

      git("diff", "--quiet", "HEAD", "--", path)
      changes[path] = after
    end
    # The release workflow stages the skill and manifest by name.
    changes.each do |path, content|
      File.write(path, content)
      git("add", "--", path)
    end
  end

  def plan
    tags = git("tag", "--merged", "HEAD", "--sort=-version:refname", "-l", "ruby/v*").lines.map(&:strip)
    last = tags.find { |tag| tag.match?(%r{\Aruby/v\d+\.\d+\.\d+\z}) }
    range = last ? "#{last}..HEAD" : "HEAD"
    shipped = %w[VERSION udibo-*/lib/** udibo-*/sig/** udibo-*/exe/** udibo-*/LICENSE udibo-*/README.md udibo-*/*.gemspec]
    messages = git("log", "--format=%B%x00", range, "--", *shipped).split("\0").map(&:strip).reject(&:empty?)
    current = File.read("VERSION").strip
    version = next_version(last&.delete_prefix("ruby/v") || "0.0.0", current, messages)
    return unless version

    raise "invalid version" unless version.match?(/\A\d+\.\d+\.\d+\z/)

    update_docs(version)
    changelog = File.read("CHANGELOG.md")
    heading = "## #{version}"
    if version != current
      changes = messages.map { |msg| "- #{msg.lines.first.strip}" }.join("\n")
      changelog = changelog.sub("# Changelog") { "# Changelog\n\n#{heading}\n\n#{changes}" }
      skill = "skills/udibo-oauth2-ruby/SKILL.md"
      File.write(skill, File.read(skill).gsub(current, version))
      File.write("VERSION", "#{version}\n")
      File.write("CHANGELOG.md", changelog)
      system("bundle", "lock", "--local", exception: true)
    end
    notes = changelog.split(/^#{Regexp.escape(heading)}$/).fetch(1).split(/^## /).first.strip
    raise "missing notes" if notes.empty?

    File.write(ENV.fetch("RELEASE_NOTES"), notes)
    File.open(ENV.fetch("GITHUB_OUTPUT"), "a") { |file| file.puts "tag=ruby/v#{version}" }
  end
end

Release.plan if __FILE__ == $PROGRAM_NAME
