# frozen_string_literal: true

module Udibo
  module OAuth2
    # Browser-facing part of the authorization server.
    class AuthorizationServer
      private

      def redirect(target, fields)
        uri = URI.parse(target)
        query = URI.encode_www_form(fields.compact)
        uri.query = [uri.query, query].compact.reject(&:empty?).join("&")
        Response.new(status: 302, headers: [["location", uri.to_s], %w[cache-control no-store]])
      end

      def authorize(params)
        reject!("unauthorized_client") unless @grants.include?("authorization_code")
        client = fixed_answer(nil) { @clients.get(params["client_id"]) }
        reject!("invalid_client") unless client
        reject!("unauthorized_client") unless client.grant_types.include?("authorization_code")
        target = params["redirect_uri"]
        if target.to_s.empty?
          unless client.redirect_uris.size == 1 && !RedirectUri.pattern?(client.redirect_uris.first)
            reject!("invalid_request")
          end
          target = client.redirect_uris.first
        end
        unless RedirectUri.match(client.redirect_uris, target)
          raise Error.new(code: "unauthorized_client",
                          message: "redirect_uri must match a callback registered for this client")
        end

        fields = { "state" => params["state"], "iss" => @issuer }
        begin
          record = authorize_user(client, params)
          return record if record.is_a?(Response)

          saved = @codes.save(record)
          stored = @codes.get(record.code.expose) if record.actor || record.dpop_jkt
          if (record.actor && stored&.actor != record.actor) ||
             (record.dpop_jkt && (saved&.dpop_jkt != record.dpop_jkt || stored&.dpop_jkt != record.dpop_jkt))
            @codes.revoke(record.code.expose)
            reject!("server_error")
          end
          redirect(target, fields.merge("code" => record.code.expose))
        rescue StandardError => e
          error = Error.at_boundary(e)
          redirect(target, fields.merge("error" => error.code, "error_description" => error.description))
        end
      end

      def authorize_user(client, params)
        reject!("request_not_supported") if params.key?("request")
        reject!("request_uri_not_supported") if params.key?("request_uri")
        reject!("invalid_request") if params["state"].to_s.empty?
        reject!("invalid_request") if params["response_type"].to_s.empty?
        reject!("unsupported_response_type") unless params["response_type"] == "code"
        scope = parse_scope(params["scope"])
        challenge = params["code_challenge"]
        if challenge
          unless params["code_challenge_method"] == "S256" && /\A[A-Za-z0-9_-]{43,128}\z/.match?(challenge)
            reject!("invalid_request")
          end
        elsif @pkce || params.key?("code_challenge_method") || nil.equal?(@keys) || params["nonce"].to_s.empty? ||
              !scope&.include?("openid") || client.token_endpoint_auth_method == "none" ||
              fixed_answer(true) { @clients.get_authenticated(client.id, nil) }
          reject!("invalid_request")
        end
        if @dpop && params.key?("dpop_jkt")
          thumbprint = params["dpop_jkt"]
          reject!("invalid_request") unless /\A[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]\z/.match?(thumbprint)
          thumbprint = thumbprint.dup.freeze
        end
        authentication = AuthenticationRequest.new(params)
        resource = read_resource(params)
        login = @login.call(client, params.freeze)
        if login.is_a?(Response)
          reject!("login_required") if authentication.prompt.include?("none")
          return login
        end
        user = @users.get(login["user"]) if login && login["user"]
        reject!("login_required") unless user
        reject!("login_required") unless authentication.satisfied_by?(login, clock: @clock)
        context = login.slice("acr", "amr", "auth_time")
        actor = login["actor"]
        validate_actor(actor) if login.key?("actor")
        scope = accept_scope(client: client, user: user, scope: scope)
        consent = @consent
        approval = if consent
                     consent.call(client: client, scope: scope, user: user, authentication: authentication,
                                  resource: resource, actor: actor)
                   else
                     login["approve"]
                   end
        case approval
        when Response
          reject!("consent_required") if authentication.prompt.include?("none")
          return approval
        when Array, Scope
          scope = (approval.is_a?(Scope) ? approval : Scope.new(approval)) & (scope || Scope.new)
        when "requested", :approve
          # The application approved the complete policy-filtered request.
        else
          reject!("consent_required") if approval.nil? && authentication.prompt.include?("consent")
          reject!("access_denied")
        end
        scope -= Scope.new(["offline_access"]) if scope && actor
        reject!("invalid_request") if !challenge && !scope&.include?("openid")
        check_resource(client, user, resource, scope, "authorization_code")
        data = { client: client, user: user, scope: scope }
        AuthorizationCode.new(client: client, user: user, scope: scope,
                              code: @codes.generate_code(**data), expires_at: @codes.expires_at(**data),
                              redirect_uri: params["redirect_uri"], nonce: params["nonce"], challenge: challenge,
                              challenge_method: params["code_challenge_method"], authentication_context: context,
                              actor: actor, resource: resource, dpop_jkt: thumbprint)
      end

      def validate_actor(actor)
        16.times do
          reject!("server_error") unless actor.is_a?(Hash) && %w[sub client_id].all? do |k|
            actor[k].is_a?(String) && !actor[k].empty?
          end
          return unless actor.key?("act")

          actor = actor["act"]
        end
        reject!("server_error")
      end

      def verify_code(client, method, params, jkt)
        value = params["code"]
        reject!("invalid_request") if value.to_s.empty?
        reject!("invalid_grant") if Secret.placeholder?(value)
        record = fixed_answer(nil) { @codes.get(value) }
        raw = params["code_verifier"].to_s
        unless Secret.placeholder?(raw)
          verifier = Secret.new(raw)
          hash = Crypto.challenge(verifier) if Crypto.valid_verifier?(verifier)
        end
        unless record
          replay_code(client, value, hash)
          reject!("invalid_grant")
        end
        reject!("invalid_grant") if Expiry.stored?(now: @clock.now, expires_at: record.expires_at)
        begin
          if params.key?("code_verifier")
            reject!("invalid_request") unless hash
            unless record.challenge && record.challenge_method == "S256" && Secret.new(record.challenge).matches?(hash)
              reject!("invalid_grant")
            end
          elsif record.challenge || @pkce
            reject!("invalid_request")
          elsif method == "none" || nil.equal?(@keys) || record.nonce.to_s.empty? || !record.scope&.include?("openid")
            reject!("invalid_grant")
          end
          reject!("invalid_grant") if record.client.id != client.id || record.redirect_uri != params["redirect_uri"]
          resource = read_resource(params)
          reject!("invalid_target") if resource && record.resource != resource
          reject!("invalid_grant") if record.dpop_jkt && record.dpop_jkt != jkt
        rescue StandardError
          consume_code(client, value, hash)
          raise
        end
        record
      end

      def replay_code(client, value, hash)
        revoked = if client.token_endpoint_auth_method != "none"
                    @tokens.revoke_code(value, client: client)
                  elsif hash
                    @tokens.revoke_code(value, client: client, code_verifier_hash: hash)
                  end
        notify(@on_code_reuse, client: client, code_hash: Crypto.sha256(value)) if revoked
      end

      def consume_code(client, value, hash)
        replay_code(client, value, hash) unless @codes.revoke(value)
      end

      def exchange(client, params, token, code, device)
        begin
          result = if device
                     @tokens.exchange_device_code(params.fetch("device_code"), authorization: device, token: token)
                   else
                     @tokens.exchange_code(params.fetch("code"), authorization: code, token: token)
                   end
          raise result.error if result.outcome == :refused
        rescue Error => e
          if e.exposed?
            if device
              @devices.revoke(device_code: params.fetch("device_code"))
            else
              consume_code(client, params.fetch("code"), code&.challenge)
            end
          end
          raise
        end
        if result.outcome == :claimed
          replay_code(client, params.fetch("code"), code&.challenge) if code
          reject!("invalid_grant")
        end
        reject!("server_error") unless result.outcome == :exchanged && result.token

        result.token
      end

      def end_session(request, params)
        handler = @end_session
        return Response.new(status: 404) unless handler || @logout

        claims = logout_claims(params["id_token_hint"])
        audiences = Array(claims["aud"]).grep(String)
        id = params["client_id"] || audiences.first
        reject!("invalid_request") if id && !id.empty? && !audiences.empty? && !audiences.include?(id)
        client = logout_client(id)
        subject = claims["sub"] if claims["sub"].is_a?(String)
        if handler
          # @type var context: end_session_context
          context = { request: request, client: client, subject: subject, logout_hint: params["logout_hint"] }
          result = handler.call(context.freeze)
        else
          @logout.call
          result = nil
        end
        logout_response(client, params, result.nil? ? {} : result)
      end

      def logout_client(id)
        @clients.get(id) if id && !id.empty?
      rescue StandardError
        nil
      end

      def logout_claims(hint)
        keys = @keys
        return {} unless keys && hint

        header = UniqueMembers.header(hint)
        return {} unless header && (!header.key?("typ") || header["typ"].to_s.casecmp?("JWT"))

        key = if header.key?("kid")
                keys.public_jwks.fetch("keys").find { |entry| entry["kid"] == header["kid"] }
              else
                keys.signing_key.public_jwk
              end
        return {} unless key

        claims = JwsKey.verified_parts(hint, key, key.fetch("alg"))&.last
        claims && claims["iss"] == @issuer ? claims : {}
      end

      def logout_response(client, params, result)
        unless result.is_a?(Hash) && (result.keys - %i[refused headers fallback]).empty? &&
               [true, false].include?(result.fetch(:refused, false))
          reject!("server_error")
        end

        refused = result[:refused]
        empty = [] # : headers
        fields = refused ? empty : result.fetch(:headers, empty)
        headers = fields.reject { |name, _| %w[location cache-control].include?(name.downcase) }
        headers << %w[cache-control no-store]
        target = result[:fallback]
        requested = params["post_logout_redirect_uri"]
        if !refused && requested && client&.post_logout_redirect_uris&.include?(requested)
          target = requested
          state = params["state"]
          if state && !state.empty?
            uri = URI.parse(requested)
            query = URI.decode_www_form(uri.query.to_s).reject { |pair| pair.first == "state" }
            uri.query = URI.encode_www_form(query << ["state", state])
            target = uri.to_s
          end
        end
        return Response.new(status: 204, headers: headers) if !target || target.empty?

        Response.new(status: 302, headers: headers << ["location", target])
      end
    end
  end
end
