# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # Organization, tier and application-role routes for the test double.
      class FakeTenant
        TIERS = %w[owner admin member].freeze
        private_constant :TIERS

        private

        def missing
          json({ detail: "Not found" }, 404)
        end

        def page(rows)
          json({ data: rows, cursors: { next: nil, prev: nil }, hasMore: false })
        end

        def organization(user, verb, uri, body)
          parts = uri.path.to_s.split("/").drop(1)
          return missing unless parts.shift(2) == %w[api organizations]

          id = parts.shift
          return collection(user, verb, body) unless id
          return offers(user) if id == "offers" && parts.empty? && verb == "GET"
          return accept(user, parts.first) if id == "offers" && verb == "POST" && parts.size == 2 && parts.last == "accept"

          group = @organizations[id]
          return missing unless group

          held = tiers(group, user)
          return missing if held.empty?
          return json(group.slice(:id, :name, :slug)) if parts.empty? && verb == "GET"
          if parts == ["members"] && verb == "GET"
            return page(group[:members].values.filter_map { |row| member(group, row) if row[:accepted] })
          end
          return missing unless held.intersect?(%w[owner admin])

          manage(group, held.include?("owner"), verb, parts, uri, body)
        end

        def collection(user, verb, body)
          return page(memberships(user).map { |id| @organizations.fetch(id).slice(:id, :name, :slug) }) if verb == "GET"
          return missing unless verb == "POST"

          slug, name = body.values_at("slug", "name")
          return Response.new(status: 400) unless name.is_a?(String) && !name.strip.empty? &&
                                                  slug.is_a?(String) && /\A[a-z0-9]+(?:-[a-z0-9]+)*\z/.match?(slug)
          return Response.new(status: 409) if @organizations.values.any? { |row| row[:slug] == slug }

          group = @organizations.fetch(create_org(SecureRandom.uuid, slug, name))
          assign(group, user, "owner")
          json(group.slice(:id, :name, :slug), 201)
        end

        def manage(group, owner, verb, parts, uri, body)
          case [verb, *parts]
          in ["PATCH"]
            return Response.new(status: 400) unless body["name"].is_a?(String) && !body["name"].strip.empty?

            group[:name] = body["name"]
            json(group.slice(:id, :name, :slug))
          in ["DELETE"]
            return Response.new(status: 403) unless owner
            if @grants.any? { |row| row[:subject] == { "type" => "organization", "id" => group[:id] } }
              return Response.new(status: 409)
            end

            @organizations.delete(group[:id])
            Response.new(status: 204)
          in ["GET", "member-roles"]
            role_options(uri)
          in ["GET", "invitations"]
            page(group[:invitations].values.map { |row| row.slice(:id, :email, :role) })
          in ["DELETE", "invitations", invitation]
            group[:invitations].delete(invitation) ? Response.new(status: 204) : missing
          in ["POST", "invitations"]
            invite(group, owner, body)
          in [_, "members", target, "roles", *tail]
            app_roles(group, target, verb, tail, body)
          in ["DELETE", "members", target, tier]
            revoke_tier(group, owner, target, tier)
          else
            missing
          end
        end

        def member(group, row)
          email = @people.fetch(row[:user])[:email]
          { id: row[:id], userId: row[:user], organizationId: group[:id], name: email, email: email,
            role: row[:tier], acceptedAt: row[:accepted] ? row[:created] : nil }
        end

        def invite(group, owner, body)
          email = body["email"].to_s.strip.downcase
          tier = body["role"]
          return Response.new(status: 400) unless TIERS.include?(tier) && /\A[^@\s]+@[^@\s]+\.[^@\s]+\z/.match?(email)
          return Response.new(status: 403) if tier == "owner" && !owner

          if body.key?("return_to")
            url = URI.parse(body["return_to"])
            unless url.is_a?(URI::HTTPS) && !url.userinfo && @redirects.any? { |r| URI.parse(r).then { |u| u.is_a?(URI::HTTPS) && u.authority == url.authority } }
              return Response.new(status: 400)
            end
          end
          user = @people.find { |_, row| row[:verified] && row[:email] == email }&.first
          if group[:invitations].values.any? do |row|
            row[:email] == email && row[:role] == tier && row[:expires] > @clock.now
          end ||
             group[:members].values.any? { |row| row[:user] == user && row[:tier] == tier }
            return Response.new(status: 409)
          end

          if user
            id = assign(group, user, tier, accepted: false)
            json({ status: "membership", membership: member(group, group[:members].fetch(id)) }, 201)
          else
            id = SecureRandom.uuid
            row = { id: id, role: tier, email: email, expires: @clock.now + 604_800 }
            group[:invitations][id] = row
            json({ status: "invitation", invitation: row.slice(:id, :role, :email) }, 201)
          end
        end

        def offers(user)
          person = @people.fetch(user)
          # @type var rows: Array[row]
          rows = []
          @organizations.each_value do |group|
            group[:members].each_value do |row|
              next unless row[:user] == user && !row[:accepted]

              rows << { id: row[:id], organizationName: group[:name], roleName: row[:tier].capitalize }
            end
            group[:invitations].each_value do |row|
              next unless person[:verified] && row[:email] == person[:email] && row[:expires] > @clock.now

              rows << { id: row[:id], organizationName: group[:name], roleName: row[:role].capitalize }
            end
          end
          json({ offers: rows, unverifiedEmail: person[:verified] ? nil : person[:email] })
        end

        def accept(user, id)
          person = @people.fetch(user)
          @organizations.each_value do |group|
            invitation = group[:invitations][id]
            if invitation
              return json({ status: "wrong-account" }) unless person[:verified] && invitation[:email] == person[:email]
              return json({ status: "expired" }) if invitation[:expires] <= @clock.now

              group[:invitations].delete(id)
              id = assign(group, user, invitation[:role])
            end
            row = group[:members][id]
            next unless row && row[:user] == user && (!row[:accepted] || invitation)

            row[:accepted] = true
            row[:created] = timestamp
            return json({ status: "accepted", membership: member(group, row) })
          end
          json({ status: "invalid" })
        end

        def revoke_tier(group, owner, user, tier)
          return Response.new(status: 403) if tier == "owner" && !owner

          members = group[:members]
          row = members.values.find { |entry| entry[:user] == user && entry[:tier] == tier }
          return missing unless row
          if tier == "owner" && row[:accepted] && members.values.one? { |entry| entry[:tier] == "owner" && entry[:accepted] }
            return Response.new(status: 409)
          end

          members.delete(row[:id])
          if row[:accepted] && tiers(group, user).empty?
            clear_member(group, user)
            members.delete_if { |_, item| item[:user] == user }
            group[:invitations].delete_if { |_, item| item[:email] == @people.fetch(user)[:email] }
          end
          Response.new(status: 204)
        end

        def role_options(uri)
          keys = URI.decode_www_form(uri.query.to_s).filter_map { |name, key| key if name == "permission" }
          if keys.size > 500
            return json(
              { fieldErrors: { permission: "Name at most 500 permission keys, as many as a tenant may register" } }, 400
            )
          end
          if keys.include?("")
            return json({ fieldErrors: { permission: "Name a permission key in every permission parameter" } }, 400)
          end

          options = TIERS.map { |slug| { slug: slug, name: slug.capitalize } }
          @roles.each_value do |role|
            options << role.slice(:id, :slug, :name) if keys.empty? || role[:permissions].intersect?(keys - @removed)
          end
          json(options)
        end

        def app_roles(group, user, verb, tail, body)
          return missing if tiers(group, user).empty?

          roles = group[:roles]
          case [verb, *tail]
          in ["GET"]
            rows = roles.values.filter_map do |row|
              next unless row[:user] == user

              role = @roles.fetch(row[:role])
              role.merge(builtInRole: nil, organizationId: nil, permissions: role[:permissions] - @removed)
            end
            json(rows)
          in ["POST"]
            id = body["roleId"]
            return Response.new(status: 400) unless id
            return missing unless @roles.key?(id)

            created = !roles.key?([user, id])
            row = roles[[user, id]] ||= { id: SecureRandom.uuid, user: user, role: id }
            json({ id: row[:id], scopeType: "organization", scopeId: group[:id], subjectId: user, roleId: id,
                   builtInRole: nil, created: created }, 201)
          in ["DELETE", id]
            return Response.new(status: 403) if TIERS.include?(id)

            roles.delete([user, id]) ? Response.new(status: 204) : missing
          else
            missing
          end
        end
      end
    end
  end
end
