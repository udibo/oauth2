# frozen_string_literal: true

# ruby codemods/seconds.rb path/to/source.rb > proposed.rb
# Only fully qualified constructors with literal labels are candidates.
# Check aliases, dynamic options, device store methods and custom adapters by hand.
require "prism"

# Rewrite only OAuth constructor keywords, leaving wire fields and transports alone.
class SecondsMigration < Prism::Visitor
  LABELS = {
    "TokenPolicy" => %w[access_token_lifetime refresh_token_lifetime refresh_token_max_lifetime],
    "DirectClient" => %w[timeout],
    "BffClient" => %w[timeout],
    "ResourceServer" => %w[clock_skew],
    "JwksTokenReader" => %w[timeout clock_skew cache_max_age max_stale min_fetch_interval],
    "RemoteTokenReader" => %w[timeout],
    "IntrospectionTokenReader" => %w[timeout],
    "JwtTokenGenerator" => %w[lifetime],
    "AuthorizationCodeService" => %w[lifetime],
    "Testing::MemoryAuthorizationCodeService" => %w[lifetime],
    "Testing::MemoryDeviceAuthorizationService" => %w[lifetime interval]
  }.freeze

  def migrate(source)
    tree = Prism.parse(source)
    raise ArgumentError, "Invalid Ruby source" unless tree.success?

    @changes = []
    visit(tree.value)
    result = source.b.dup
    @changes.sort.reverse_each { |offset, key, suffix| result[offset, key.bytesize + 1] = key + suffix }
    result.force_encoding(source.encoding)
  end

  def visit_call_node(node)
    super
    return unless node.name == :new && node.receiver && node.arguments

    name = node.receiver.location.slice.delete_prefix("::")
    return unless name.start_with?("Udibo::OAuth2::")

    labels = LABELS[name.delete_prefix("Udibo::OAuth2::")]
    return unless labels

    node.arguments.arguments.grep(Prism::KeywordHashNode).each do |keywords|
      pairs = keywords.elements.grep(Prism::AssocNode)
      keys = pairs.map { |pair| pair.key.location.slice }
      next unless labels.any? { |key| keys.include?("#{key}:") }

      if pairs.size != keywords.elements.size || keys.any? { |key| !key.match?(/\A[a-z_][a-z0-9_]*:\z/) } ||
         keys.uniq != keys || labels.any? { |key| keys.include?("#{key}:") && keys.include?("#{key}_seconds:") }
        warn "Review dynamic or conflicting keywords at line #{node.location.start_line}"
        next
      end
      pairs.each do |pair|
        key = pair.key.location.slice
        next unless key.end_with?(":") && labels.include?(key.chop)

        suffix = pair.value.is_a?(Prism::ImplicitNode) ? "_seconds: #{key.chop}" : "_seconds:"
        @changes << [pair.key.location.start_offset, key.chop, suffix]
      end
    end
  end
end

print SecondsMigration.new.migrate(File.binread(ARGV.fetch(0))) if $PROGRAM_NAME == __FILE__
