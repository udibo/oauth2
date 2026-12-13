# frozen_string_literal: true

module Udibo
  module OAuth2
    # Grants from already authenticated claims. Scope comes from the validated token.
    class Authorization
      # Granted OAuth scope, if known.
      # @example
      #   Udibo::OAuth2::Authorization.new.scope
      attr_reader :scope

      # Application roles, separate from active organization roles.
      # @example
      #   Udibo::OAuth2::Authorization.new(roles: ["staff"]).roles
      attr_reader :roles

      # Explicit permission names.
      # @example
      #   Udibo::OAuth2::Authorization.new(permissions: ["read"]).permissions
      attr_reader :permissions

      # Active organization with :id, optional :slug and :roles.
      # @example
      #   Udibo::OAuth2::Authorization.from_claims({"org_id" => "north"}).organization
      attr_reader :organization

      # Snapshot the application grants for one request.
      # @example
      #   Udibo::OAuth2::Authorization.new(organization: {id: "north", roles: ["editor"]})
      def initialize(scope: nil, roles: [], permissions: [], organization: nil)
        raise ArgumentError, "expected Scope" unless scope.nil? || scope.is_a?(Scope)

        @scope = scope
        @roles = names(roles)
        @permissions = names(permissions)
        @organization = organization && context(organization)
        freeze
      end

      # Read exact string claims. An organization requires a string org_id.
      # @example
      #   Udibo::OAuth2::Authorization.from_claims({"roles" => ["staff"]})
      def self.from_claims(claims, scope: nil)
        data = claims || {}
        # @type var strings: ^(String) -> Array[String]
        strings = lambda do |name|
          values = data[name]
          values.is_a?(Array) ? values.grep(String) : []
        end
        id = data["org_id"]
        slug = data["org_slug"]
        if id.is_a?(String)
          organization = { id: id, slug: slug.is_a?(String) ? slug : nil, roles: strings.call("org_roles") }
        end
        new(scope: scope, roles: strings.call("roles"), permissions: strings.call("permissions"),
            organization: organization)
      end

      # Check a space-delimited scope requirement.
      # @example
      #   Udibo::OAuth2::Authorization.new(scope: Udibo::OAuth2::Scope.parse("read")).scope?("read")
      def scope?(value)
        !scope.nil? && Scope.satisfied?(granted: scope, required: Scope.parse(value))
      end

      # Check an application permission.
      # @example
      #   Udibo::OAuth2::Authorization.new(permissions: ["edit"]).can?("edit")
      def can?(permission)
        permissions.include?(permission)
      end

      # Check an application role.
      # @example
      #   Udibo::OAuth2::Authorization.new(roles: ["staff"]).role?("staff")
      def role?(role)
        roles.include?(role)
      end

      # Check an active organization role.
      # @example
      #   Udibo::OAuth2::Authorization.new(organization: {id: "north", roles: ["editor"]}).org_role?("editor")
      def org_role?(role)
        active = organization
        active ? active.fetch(:roles).include?(role) : false
      end

      # Match any active organization, or select by exactly one of id or slug.
      # @example
      #   Udibo::OAuth2::Authorization.new(organization: {id: "north"}).in_organization?(id: "north")
      def in_organization?(match = :any)
        active = organization
        return false unless active
        return true if match == :any

        match.is_a?(Hash) && match.size == 1 && match.all? do |key, value|
          %i[id slug].include?(key) && value.is_a?(String) && value == active[key]
        end
      end

      # Return the first missing non-scope requirement or nil. Check OAuth scope separately.
      # @example
      #   Udibo::OAuth2::Authorization.new.unmet(roles: ["editor"])
      def unmet(organization: nil, roles: [], org_roles: [], permissions: [])
        [roles, org_roles, permissions].each do |list|
          unless list.is_a?(Array) && list.all? { |item| item.is_a?(String) && !item.empty? }
            raise ArgumentError, "invalid grant requirement"
          end
        end
        if !organization.nil? && !in_organization?(organization)
          return { kind: :organization, required: organization }.freeze
        end

        roles.each { |role| return { kind: :role, required: role }.freeze unless role?(role) }
        org_roles.each { |role| return { kind: :org_role, required: role }.freeze unless org_role?(role) }
        permissions.each { |name| return { kind: :permission, required: name }.freeze unless can?(name) }
        nil
      end

      # Enforce non-scope grants inside ResourceServer#protect.
      # @example
      #   Udibo::OAuth2::Authorization.new(roles: ["editor"]).require!(roles: ["editor"])
      def require!(organization: nil, roles: [], org_roles: [], permissions: [])
        failure = unmet(organization: organization, roles: roles, org_roles: org_roles, permissions: permissions)
        return unless failure

        label = failure.fetch(:kind).to_s.sub("org_role", "organization role")
        value = failure.fetch(:required)
        if failure.fetch(:kind) == :organization
          value = if value == :any
                    "an active organization"
                  elsif value.is_a?(Hash) && value[:id].is_a?(String)
                    value[:id]
                  elsif value.is_a?(Hash) && value[:slug].is_a?(String)
                    "slug #{value[:slug]}"
                  else
                    "a named organization"
                  end
        end
        raise Error.new(code: "insufficient_permissions", message: "requires #{label}: #{value}")
      end

      private

      def context(org)
        id = org[:id]
        slug = org[:slug]
        raise ArgumentError, "invalid organization" unless id.is_a?(String) && (slug.nil? || slug.is_a?(String))

        { id: id.dup.freeze, slug: slug&.dup&.freeze, roles: names(org.fetch(:roles, [])) }.compact.freeze
      end

      def names(list)
        raise ArgumentError, "invalid grants" unless list.is_a?(Array) && list.all?(String)

        list.to_set { |name| name.dup.freeze }.freeze
      end
    end
  end
end
