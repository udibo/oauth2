# frozen_string_literal: true

module Udibo
  module OAuth2
    # Device flow and delegated access-token exchange operations.
    class AuthorizationServer
      DEVICE = "urn:ietf:params:oauth:grant-type:device_code"
      EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
      ACCESS = "urn:ietf:params:oauth:token-type:access_token"
      private_constant :DEVICE, :EXCHANGE, :ACCESS

      private

      def authorize_device(client, params)
        reject!("unauthorized_client") unless @devices && client.grant_types.include?(DEVICE)
        scope = parse_scope(params["scope"])
        data = { client: client, scope: scope }
        record = DeviceAuthorization.new(client: client, scope: scope,
                                         device_code: @devices.generate_device_code(**data),
                                         user_code: @devices.generate_user_code(**data), interval: @devices.interval_seconds,
                                         expires_at: @devices.expires_at(**data))
        response = HttpBoundary.json({ "device_code" => record.device_code.expose, "user_code" => record.user_code.expose,
                                       "verification_uri" => @verification_uri, "interval" => record.interval,
                                       "expires_in" => (record.expires_at - @clock.now).floor })
        @devices.save(record)
        response
      end

      def poll_device(client, params)
        code = params["device_code"]
        reject!("invalid_request") if code.to_s.empty?
        reject!("invalid_grant") if Secret.placeholder?(code)
        record = fixed_answer(nil) { @devices.get_by_device_code(code) }
        reject!("invalid_grant") unless record && record.client.id == client.id
        reject!("expired_token") if Expiry.stored?(now: @clock.now, expires_at: record.expires_at)
        reject!("access_denied") if record.denied
        if record.last_polled && @clock.now < record.last_polled + record.interval
          @devices.update_last_polled(device_code: code, interval: record.interval + 5)
          reject!("slow_down")
        end
        unless record.authorized?
          @devices.update_last_polled(device_code: code, interval: record.interval)
          reject!("authorization_pending")
        end
        @devices.update_last_polled(device_code: code, interval: record.interval)
        record
      end

      def issue_exchange(client, params, jkt, requested_scope)
        # @type var event: Hash[Symbol, untyped]
        event = { client: client }
        reject!("invalid_request") unless params["subject_token_type"] == ACCESS && !params["subject_token"].to_s.empty?
        reject!("invalid_request") unless params.fetch("requested_token_type", ACCESS) == ACCESS
        actor_present = params.key?("actor_token") || params.key?("actor_token_type")
        if actor_present && (params["actor_token_type"] != ACCESS || params["actor_token"].to_s.empty?)
          reject!("invalid_request")
        end

        resource = ResourceIndicator.read(params.fetch("resource", []))
        audience = ResourceIndicator.read([params.fetch("audience")]) if params.key?("audience")
        reject!("invalid_target") if audience && resource && audience != resource
        resource ||= audience
        subject = read_subject(params.fetch("subject_token"), jkt)
        user = subject.user || reject!("invalid_request")
        event.merge!(subject_client_id: subject.client.id, user: user,
                     exchanged_from: Crypto.sha256(subject.access_token.expose))
        if actor_present
          actor_token = read_subject(params.fetch("actor_token"), jkt)
          reject!("invalid_request") if actor_token.client.id != client.id || actor_token.actor || actor_token.exchanged_from
        end
        actor = { "sub" => actor_token&.user&.id || client.id, "client_id" => client.id,
                  "act" => subject.actor }.compact.freeze
        validate_actor(actor)
        ancestor = actor
        @max_actor_depth.times { ancestor = ancestor["act"] if ancestor }
        reject!("invalid_request") if ancestor

        scope = requested_scope || subject.scope
        [subject, actor_token].compact.each do |source|
          reject!("invalid_scope") if scope&.any? && !Scope.satisfied?(granted: source.scope, required: scope)
        end
        scope = accept_scope(client: client, user: user, scope: scope)
        reject!("invalid_target") if resource && !@resources && !@resource_policy
        resource ||= subject.resource
        event.merge!(actor: actor, scope: scope, resource: resource)
        check_resource(client, user, resource, scope, EXCHANGE)
        check_delegation(subject, actor)
        # @type var context: exchange_context
        context = { client: client, subject: subject, actor_token: actor_token, actor: actor, scope: scope,
                    resource: resource }.freeze
        reject!("invalid_request") unless @exchange_policy.call(context) == true

        issued_actor = @impersonation&.call(context) == true ? subject.actor : actor
        data = { client: client, user: user, scope: scope, actor_expiry: actor_token&.access_token_expires_at }
        token = build_token(data, subject, EXCHANGE, jkt, resource, issued_actor)
        response = token_response(token, nil)
        save_exchange(token)
        notify(@on_exchange, **event, outcome: :issued, expires_at: token.access_token_expires_at)
        response
      rescue StandardError => e
        notify(@on_exchange, **event, outcome: :refused, error: Error.at_boundary(e).code)
        raise
      end

      def check_delegation(subject, actor)
        value = subject.access_token.expose
        if value.count(".") == 2
          claims = verified_subject_claims(value)
          allowed = @allow_missing_subject_expiry_for_issuer
          required = allowed.nil? || allowed != claims["iss"]
          reject!("invalid_request") if Expiry.jwt?(now: @clock.now, exp: claims.fetch("exp", ABSENT), required: required)
          check_actor_restriction(claims, actor)
        end
        check_actor_restriction(subject.claims, actor)
      end

      def check_actor_restriction(claims, actor)
        return unless claims&.key?("may_act")

        allowed = claims.fetch("may_act")
        expected = actor.slice("sub", "client_id").merge("iss" => @issuer)
        reject!("invalid_request") unless allowed.is_a?(Hash) && allowed.all? { |k, v| expected.key?(k) && expected[k] == v }
      end

      def verified_subject_claims(value)
        provider = @keys || reject!("server_error")
        provider.public_jwks.fetch("keys").each do |key|
          claims = Jwt.verify(value, key: key, algorithm: key.fetch("alg"), clock: @clock)
          return claims if claims
        end
        reject!("invalid_request")
      end

      def save_exchange(token)
        saved = @tokens.save(token)
        value = saved.access_token.expose
        read_back = @tokens.get_token(value) || reject!("invalid_grant")
        return if [saved, read_back].all? do |entry|
          entry.actor == token.actor && entry.exchanged_from == token.exchanged_from &&
          entry.resource == token.resource && entry.confirmation == token.confirmation &&
          token.access_token.matches?(entry.access_token.expose)
        end

        @tokens.revoke(value)
        reject!("server_error")
      end

      def read_subject(value, jkt)
        reject!("invalid_request") if Secret.placeholder?(value)
        token = fixed_answer(nil) { @tokens.get_token(value) }
        reject!("invalid_request") unless token&.access_token&.matches?(value)
        reject!("invalid_request") if token.confirmation && (!jkt || token.confirmation["jkt"] != jkt)
        reject!("invalid_request") if Expiry.stored?(now: @clock.now, expires_at: token.access_token_expires_at)
        token
      end
    end
  end
end
