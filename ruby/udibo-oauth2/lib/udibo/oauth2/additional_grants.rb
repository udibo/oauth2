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
                                         user_code: @devices.generate_user_code(**data), interval: @devices.interval,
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

      def exchange_subject(client, params)
        reject!("invalid_request") unless params["subject_token_type"] == ACCESS && !params["subject_token"].to_s.empty?
        reject!("invalid_request") unless params.fetch("requested_token_type", ACCESS) == ACCESS
        reject!("invalid_target") if params.key?("audience") || params.key?("resource")
        subject = read_subject(params["subject_token"])
        reject!("invalid_grant") unless subject.user && @exchange_policy.call(client, subject)
        actor_id = client.id
        if params.key?("actor_token") || params.key?("actor_token_type")
          reject!("invalid_request") unless params["actor_token_type"] == ACCESS && !params["actor_token"].to_s.empty?
          actor_token = read_subject(params["actor_token"])
          reject!("invalid_grant") unless actor_token.client.id == client.id
          actor_id = actor_token.user&.id || client.id
        end
        actor = { "sub" => actor_id, "client_id" => client.id, "act" => subject.actor }.compact
        validate_actor(actor)
        scope = parse_scope(params["scope"]) || subject.scope
        reject!("invalid_scope") if scope && !Scope.satisfied?(granted: subject.scope, required: scope)
        [subject, scope, actor]
      end

      def read_subject(value)
        reject!("invalid_grant") if Secret.placeholder?(value)
        token = fixed_answer(nil) { @tokens.get_token(value) }
        reject!("invalid_grant") if !token || token.confirmation || Expiry.stored?(now: @clock.now,
                                                                                   expires_at: token.access_token_expires_at)
        token
      end
    end
  end
end
