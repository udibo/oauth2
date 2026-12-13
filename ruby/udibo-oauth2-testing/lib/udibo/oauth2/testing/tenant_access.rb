# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # Resolve grants against live memberships, including after a refresh.
      class FakeTenant
        private

        def create_org(id, slug, name)
          raise ArgumentError if @organizations.key?(id) || @organizations.values.any? { |group| group[:slug] == slug }

          @organizations[id] = { id: id, slug: slug, name: name, members: {}, permissions: {}, roles: {}, invitations: {} }
          id
        end

        def assign(group, user, tier, accepted: true)
          id = SecureRandom.uuid
          group[:members][id] = { id: id, user: user, tier: tier, accepted: accepted, created: timestamp }
          id
        end

        def clear_member(group, user)
          group[:permissions].delete(user)
          group[:roles].delete_if { |_, row| row[:user] == user }
        end

        def tiers(group, user)
          group[:members].values.filter_map { |row| row[:tier] if row[:user] == user && row[:accepted] }
        end

        def memberships(user)
          @organizations.filter_map { |id, group| id unless tiers(group, user).empty? }
        end

        def list_memberships(user)
          rows = memberships(user).map do |id|
            group = @organizations.fetch(id)
            { org_id: id, org_slug: group[:slug], name: group[:name], roles: tiers(group, user) }
          end
          json({ memberships: rows, cursor: nil })
        end

        def permissions(user, org = nil)
          return [] unless user

          keys = @people.fetch(user)[:permissions].dup
          if org && memberships(user).include?(org)
            group = @organizations.fetch(org)
            keys.concat(group[:permissions].fetch(user, Array.new(0)))
            group[:roles].each_value do |row|
              keys.concat(@roles.fetch(row[:role])[:permissions]) if row[:user] == user
            end
          end
          keys.uniq - @removed
        end

        def effective(user, type, id)
          return permissions(user, id) if type == "organization"

          keys = permissions(user)
          @grants.each do |row|
            next unless row[:resource] == { "type" => type, "id" => id }

            subject = row[:subject]
            held = subject["type"] == "user" ? user == subject["id"] : memberships(user).include?(subject["id"])
            keys.concat(row[:permissions]) if held
          end
          keys - @removed
        end

        def check(user, binding, body, batch)
          keys = body["permissions"]
          keys = [keys] if keys.is_a?(String)
          unless keys.is_a?(Array) && keys.size.between?(1, 50) && keys.all? { |key| key.is_a?(String) && !key.empty? }
            return Response.new(status: 400)
          end

          org = claims(user, binding)[:org_id]
          resource = body.fetch("resource", org && { "type" => "organization", "id" => org })
          if batch || body.key?("resource")
            return Response.new(status: 400) unless resource.is_a?(Hash) && resource["type"].is_a?(String)
            return Response.new(status: 400) unless batch || resource["id"].is_a?(String)
          end
          type = resource && resource["type"]
          if type && type != "organization" && @grants.none? { |row| row[:resource]["type"] == type }
            return Response.new(status: 400)
          end

          ids = batch ? resource&.fetch("ids", nil) : [resource && resource["id"]]
          return Response.new(status: 400) unless ids.is_a?(Array) && ids.size.between?(1, 100)

          return Response.new(status: 400) if resource && !ids.all?(String)

          results = ids.to_h do |id|
            return Response.new(status: 404) if type == "organization" && !@organizations.key?(id)

            held = effective(user, type, id)
            [id, keys.to_h { |key| [key, held.include?(key)] }]
          end
          json({ subject: user, resource: batch ? { type: type } : resource,
                 results: batch ? results : results.values.first })
        end

        def resources(token, uri)
          return json({ reason: "user_token" }, 403) if token.user
          unless token.scope&.include?("identity:organizations:read") &&
                 token.client.permissions.include?("resource_grants.read")
            return Response.new(status: 404)
          end

          query = HttpBoundary.parameters(uri.query.to_s)
          type, id = query.values_at("type", "id")
          if !type.to_s.size.between?(1, 64) || !id.to_s.size.between?(1, 255) || /[\x00-\x1f\x7f]/.match?("#{type}#{id}")
            return json({ fieldErrors: { resource: "Invalid resource" } }, 400)
          end
          return json({ fieldErrors: { type: "Unknown type" } }, 400) unless @grants.any? do |g|
            g[:resource]["type"] == type
          end

          resource = { "type" => type, "id" => id }
          rows = @grants.filter_map do |row|
            next unless row[:resource] == resource

            subject = row[:subject]
            { id: row[:id], roleId: row[:role], roleSlug: row[:role], roleName: row[:role], builtInRole: nil,
              subjectType: subject["type"], subjectId: subject["id"], subjectActive: true, subjectRole: nil,
              subjectName: subject["id"] }
          end
          json({ resource: resource, grants: rows.sort_by { |row| row[:roleName].to_s } })
        end

        def account(user, sid, verb, path, body)
          person = @people.fetch(user)
          sessions = @sessions.select { |_, row| row[:user] == user }
          links = person[:links]
          case [verb, path]
          in ["GET", ""]
            json({ userMetadata: person[:metadata] })
          in ["PATCH", ""]
            patch = body["userMetadata"]
            return Response.new(status: 400) unless body.size == 1 && patch.is_a?(Hash)

            merged = person[:metadata].merge(patch).compact
            return Response.new(status: 400) if JSON.generate(merged, max_nesting: 8).bytesize > 16_384

            person[:metadata] = merged
            json({ userMetadata: merged })
          in ["GET", "/sessions"]
            rows = sessions.map do |id, row|
              { id: id, current: id == sid, createdAt: row[:created], lastActiveAt: row[:created], userAgent: nil,
                ipAddress: nil }
            end
            json({ sessions: rows.sort_by { |row| row[:current] ? 0 : 1 } })
          in ["POST", "/sessions/revoke-others"]
            return Response.new(status: 400) unless body.empty?

            others = sessions.keys - [sid]
            others.each { |id| @sessions.delete(id) }
            json({ revoked: others.size })
          in ["DELETE", %r{\A/sessions/[^/]+\z}]
            id = path.delete_prefix("/sessions/")
            return Response.new(status: 404) unless sessions.key?(id)
            return json({ reason: "current_session" }, 409) if id == sid

            @sessions.delete(id)
            Response.new(status: 204)
          in ["GET", "/linked-accounts"]
            json({ identities: links.values, hasPassword: person[:password], connectable: [] })
          in ["DELETE", %r{\A/linked-accounts/[^/]+\z}]
            id = path.delete_prefix("/linked-accounts/")
            return Response.new(status: 404) unless links.key?(id)
            return json({ reason: "last_method" }, 409) if !person[:password] && links.one?

            links.delete(id)
            Response.new(status: 204)
          else
            Response.new(status: 404)
          end
        end
      end
    end
  end
end
