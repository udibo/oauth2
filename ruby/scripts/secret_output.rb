# frozen_string_literal: true

module RuboCop
  module Cop
    module Udibo
      # Guard implicit conversion at output boundaries, including literal
      # containers and local aliases in the enclosing method.
      class SecretOutput < Base
        MSG = "Do not implicitly serialize a Secret or log its exposed value."
        FIELDS = %i[access_token refresh_token private_jwk device_code client_secret code_verifier].freeze
        SERIALIZERS = %w[JSON.generate JSON.dump URI.encode_www_form ActiveSupport::JSON.encode].freeze
        LOGGING = %i[debug info warn error fatal puts print p].freeze

        def on_send(node)
          if %i[to_s inspect to_json as_json].include?(node.method_name)
            check(node.receiver)
          elsif SERIALIZERS.include?("#{node.receiver&.const_name}.#{node.method_name}")
            node.arguments.each { |arg| check(arg) }
          elsif LOGGING.include?(node.method_name)
            node.arguments.each { |arg| check(arg, logging: true) }
          end
        end
        alias on_csend on_send

        def on_dstr(node)
          node.each_child_node(:begin) { |part| check(part.children.first) }
        end

        private

        def check(node, logging: false)
          add_offense(node) if node && credential?(node, logging, [])
        end

        def credential?(node, logging, seen)
          return false unless node
          return node.each_child_node.any? { |child| credential?(child, logging, seen) } if node.type?(:hash, :array, :pair)
          return local?(node, logging, seen) if node.lvar_type?
          return false unless node.type?(:send, :csend)
          return true if logging && node.method_name == :expose
          return true if FIELDS.include?(node.method_name) && node.arguments.empty?

          node.method_name == :new && node.receiver&.const_name.to_s.split("::").last == "Secret"
        end

        def local?(node, logging, seen)
          name = node.children.first
          return false if seen.include?(name)

          scope = node.each_ancestor(:def, :defs).first || processed_source.ast
          scope.each_descendant(:lvasgn).any? do |assignment|
            assignment.children.first == name && assignment.source_range.begin_pos < node.source_range.begin_pos &&
              credential?(assignment.children[1], logging, seen + [name])
          end
        end
      end
    end
  end
end
