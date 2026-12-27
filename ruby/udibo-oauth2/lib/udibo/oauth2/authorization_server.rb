# frozen_string_literal: true

module Udibo
  module OAuth2
    # Dispatch OAuth 2.0 requests against application-owned services.
    class AuthorizationServer
      # Built-in grant types in discovery order. Extension grants follow them.
      BUILT_IN_GRANT_TYPES = PROTOCOL.fetch("grant_order")

      # Absolute endpoint URLs, keyed by the shared endpoint names.
      # @example
      #   server = Udibo::OAuth2::Testing::MemoryAuthorizationServer.new.server
      #   server.endpoints.fetch("token")
      attr_reader :endpoints

      # Call machine endpoints in process. Only the configured issuer and
      # exact endpoint paths are accepted. Drive browser navigation separately.
      # Synchronous service calls must implement their own deadlines.
      # @example
      #   server = Udibo::OAuth2::Testing::MemoryAuthorizationServer.new.server
      #   url = server.endpoints.fetch("metadata")
      #   server.local_transport.call(Udibo::OAuth2::Request.new(method: "GET", url: url))
      def local_transport
        LocalTransport.new(self)
      end

      # Internal transport for calls to a single configured issuer.
      class LocalTransport
        def initialize(server)
          @server = server
          @targets = server.endpoints.except("authorization", "endSession").invert.freeze
        end

        def call(request, timeout: 10, max_bytes: 65_536)
          unless timeout.is_a?(Numeric) && timeout.finite? && timeout.positive? &&
                 max_bytes.is_a?(Integer) && max_bytes.positive?
            raise ArgumentError, "invalid HTTP limits"
          end

          name = @targets[request.url.partition("?").first]
          unless name && !request.url.include?("#") && ENDPOINTS.fetch(name).fetch("methods").include?(request.method)
            raise TransportError, "not a local machine endpoint"
          end

          response = @server.call(request)
          raise ResponseTooLarge, "response exceeds limit" if response.body.bytesize > max_bytes

          response
        end
      end
      private_constant :LocalTransport

      # Resolve enabled grants and their store operations once, before accepting traffic.
      # require_pkce: false permits only confidential OpenID clients to omit a challenge.
      # The client must check its nonce in the signed ID token before using any token.
      # end_session: and logout: run for every end-session request, cross-site GETs included,
      # so any page can sign a user out of the provider. Use end_session:, which receives the
      # request and the verified hint's subject, to decide what to end.
      #
      # Signed exchange subjects need signing keys and a valid exp even when the store returns claims.
      # allow_missing_subject_expiry_for_issuer: permits a missing exp only for that exact nonblank issuer.
      # @example
      #   kit = Udibo::OAuth2::Testing
      #   users = kit::MemoryUserService.new
      #   clients = kit::MemoryClientService.new
      #   tokens = kit::MemoryTokenStore.new(users: users, clients: clients)
      #   Udibo::OAuth2::AuthorizationServer.new(issuer: "https://issuer.example", clients: clients,
      #     tokens: tokens, client_credentials: true)
      def initialize(issuer:, clients:, tokens:, scopes: nil, users: nil, codes: nil, login: nil, logout: nil,
                     end_session: nil, require_oidc: false, logger: nil,
                     max_id_token_bytes: DEFAULTS.fetch("max_id_token_bytes"),
                     max_body_bytes: DEFAULTS.fetch("max_request_body_bytes"),
                     max_token_body_bytes: DEFAULTS.fetch("max_token_body_bytes"),
                     on_token_reuse: nil, on_rotated_out_revocation: nil, on_code_reuse: nil, replay_grace_seconds: 0,
                     consent: nil, clock: Clock.new, policy: nil, generator: nil, signing_keys: [],
                     access_token_claims: nil,
                     device_code: false, devices: nil, verification_uri: nil, token_exchange: nil,
                     allow_missing_subject_expiry_for_issuer: nil,
                     resource_policy: nil, on_exchange: nil, impersonation: nil, max_actor_depth: 4,
                     extra_grants: {}, claims_supported: nil, acr_values: nil,
                     client_credentials: false, password: false, authorization_code: false, refresh_token: false,
                     require_pkce: true, realm: DEFAULTS.fetch("realm"), claims: nil, dpop: nil, resource_indicators: nil,
                     can_introspect: nil, introspection_claims: nil, allow_insecure_issuer: false)
        uri = URI.parse(issuer)
        unless uri.is_a?(URI::HTTP) && (allow_insecure_issuer || uri.scheme == "https") &&
               uri.host && !uri.userinfo && !uri.query && !uri.fragment
          raise ArgumentError, "invalid issuer"
        end

        @issuer = issuer.dup.freeze
        @endpoints = ENDPOINTS.transform_values do |entry|
          (@issuer.delete_suffix("/") + entry.fetch("path")).freeze
        end.freeze
        @base_path = uri.path.to_s.delete_suffix("/").freeze
        @realm = HttpBoundary.realm(realm).freeze
        @clients = clients
        @tokens = tokens
        @users = users
        @codes = codes
        raise ArgumentError, "consent must be callable" unless consent.nil? || consent.respond_to?(:call)

        @consent = consent
        unless [on_token_reuse, on_rotated_out_revocation, on_code_reuse].compact.all? { |hook| hook.respond_to?(:call) }
          raise ArgumentError, "expected callable revocation observers"
        end
        unless (replay_grace_seconds.is_a?(Integer) || replay_grace_seconds.is_a?(Float)) &&
               replay_grace_seconds.finite? && replay_grace_seconds >= 0
          raise ArgumentError, "invalid replay grace"
        end

        @on_token_reuse = on_token_reuse
        @on_rotated_out_revocation = on_rotated_out_revocation
        @on_code_reuse = on_code_reuse
        @replay_grace = replay_grace_seconds
        @login = login
        raise ArgumentError, "choose one logout callback" if end_session && logout
        raise ArgumentError, "expected end-session callable" unless end_session.nil? || end_session.respond_to?(:call)

        @end_session = end_session
        @logout = logout
        @clock = clock
        @scopes = scopes
        @policy = policy || TokenPolicy.new(clock: clock)
        @keys = case signing_keys
                when Array
                  StaticSigningKeyProvider.new(signing_keys) unless signing_keys.empty?
                else
                  signing_keys
                end
        unless [true, false].include?(require_oidc) && (!require_oidc || @keys)
          raise ArgumentError, "require_oidc needs signing keys"
        end
        unless (max_id_token_bytes.is_a?(Integer) || max_id_token_bytes.is_a?(Float)) && max_id_token_bytes.positive?
          raise ArgumentError, "invalid ID token budget"
        end
        raise ArgumentError, "invalid request limit" unless max_body_bytes.is_a?(Integer) && max_body_bytes.positive?

        @logger = logger
        @id_limit = max_id_token_bytes
        @body_limit = max_body_bytes
        @generator = generator
        @opaque = TokenGenerator.new
        # @type var services: Hash[Symbol, untyped]
        services = { clients: clients, tokens: tokens, policy: @policy, generator: generator || @opaque }
        Grant.service_requirements(allow_refresh_token: refresh_token).each do |name, methods|
          methods.each { |operation| services.fetch(name).public_method(operation) }
        end
        @access_claims = access_token_claims
        @claims = claims
        @dpop = dpop
        raise ArgumentError, "choose one resource policy" if resource_indicators && resource_policy
        raise ArgumentError, "invalid actor depth" unless max_actor_depth.is_a?(Integer) && max_actor_depth.between?(1, 8)
        raise ArgumentError, "exchange policy required" if !token_exchange && (impersonation || on_exchange)

        @resource_policy = resource_policy
        @max_actor_depth = max_actor_depth
        @on_exchange = on_exchange
        @impersonation = impersonation
        @resources = resource_indicators&.map { |item| item.dup.freeze }&.freeze
        @can_introspect = can_introspect
        @extra_claims = introspection_claims
        @pkce = !false.equal?(require_pkce)
        @grants = []
        if authorization_code
          raise ArgumentError, "missing authorization services" unless login && codes && users

          @tokens.public_method(:exchange_code)
          @tokens.public_method(:revoke_code)
          @grants << "authorization_code"
        end
        if device_code
          raise ArgumentError, "missing device services" unless devices && verification_uri

          # Check adapters compiled against the previous service protocol.
          # @type var candidate: untyped
          candidate = devices
          unless candidate.respond_to?(:interval_seconds) && candidate.respond_to?(:lifetime_seconds)
            raise ArgumentError, "device service must provide interval_seconds and lifetime_seconds"
          end

          @tokens.public_method(:exchange_device_code)
          @devices = devices
          @verification_uri = verification_uri.dup.freeze
          @grants << DEVICE
        end
        if refresh_token
          %i[rotate get_refresh_token get_revoked_refresh_token revoke_family save_refresh_token].each do |name|
            @tokens.public_method(name)
          end
          if @replay_grace.positive?
            @tokens.public_method(:within_replay_grace?)
            @tokens.public_method(:live_refresh_token?)
          end
          @grants << "refresh_token"
        end
        @grants << "client_credentials" if client_credentials
        raise ArgumentError, "missing user service" if password && !@users

        @grants << "password" if password
        issuer_exception = allow_missing_subject_expiry_for_issuer
        unless issuer_exception.nil? || (token_exchange && issuer_exception.is_a?(String) &&
                                         issuer_exception.match?(/[^\p{Z}\t-\r\ufeff]/))
          raise ArgumentError, "a nonblank subject issuer and token exchange policy are required"
        end

        @allow_missing_subject_expiry_for_issuer = issuer_exception&.dup&.freeze
        @exchange_policy = token_exchange
        @grants << EXCHANGE if token_exchange
        @claims_supported = claims_supported&.map { |item| item.dup.freeze }&.freeze
        @acr_values = acr_values&.map { |item| item.dup.freeze }&.freeze
        extra_grants.each_key do |grant|
          raise ArgumentError, "reserved grant" if BUILT_IN_GRANT_TYPES.include?(grant)

          GrantType.parse(grant)
          @grants << grant.dup.freeze
        end
        @extra = extra_grants.dup.freeze
        @grants.freeze
        @resource = ResourceServer.new(token_reader: tokens, clock: clock, realm: realm, dpop: dpop,
                                       max_token_body_bytes: max_token_body_bytes)
      rescue NameError => e
        raise ArgumentError, "missing token store operation #{e.name}"
      end

      # Protect a local resource with the issuer's own token reader and DPoP policy.
      # @example
      #   api = Udibo::OAuth2::Testing::MemoryAuthorizationServer.new.server
      #   request = Udibo::OAuth2::Request.new(method: "GET", url: "https://issuer.example/articles")
      #   api.protect(request) { |_token| Udibo::OAuth2::Response.new(status: 204) }
      def protect(request, required_scope: nil, &)
        @resource.protect(request, required_scope: required_scope, &)
      end

      # Handle a core request, containing application failures at the HTTP boundary.
      # @example
      #   kit = Udibo::OAuth2::Testing
      #   users = kit::MemoryUserService.new
      #   clients = kit::MemoryClientService.new
      #   tokens = kit::MemoryTokenStore.new(users: users, clients: clients)
      #   server = Udibo::OAuth2::AuthorizationServer.new(issuer: "https://issuer.example", clients: clients,
      #     tokens: tokens, client_credentials: true)
      #   server.call(Udibo::OAuth2::Request.new(method: "GET", url: "https://issuer.example/.well-known/oauth-authorization-server"))
      def call(request)
        uri = URI.parse(request.url)
        name, endpoint = ENDPOINTS.find { |_, spec| @base_path + spec.fetch("path") == uri.path }
        return Response.new(status: 404) unless endpoint

        methods = endpoint.fetch("methods")
        return Response.new(status: 405, headers: [["allow", methods.join(", ")]]) unless methods.include?(request.method)

        if request.method == "POST" && request.body.bytesize > @body_limit
          return HttpBoundary.failure(Error.new(code: "invalid_request"), status_override: 413)
        end

        reject!("not_found") unless @keys || !%w[oidcMetadata userinfo jwks endSession].include?(name)
        case name
        when "metadata", "oidcMetadata" then HttpBoundary.json(metadata, cache: DEFAULTS.fetch("discovery_cache_control"),
                                                                         pragma: false)
        when "jwks" then HttpBoundary.json(@keys&.public_jwks || raise(Error.new(code: "not_found")),
                                           cache: DEFAULTS.fetch("jwks_cache_control"))
        when "userinfo"
          @resource.protect(request, required_scope: Scope.new(["openid"])) do |token|
            reject!("invalid_token") unless token.user
            HttpBoundary.json(user_claims(token))
          end
        else
          bind_code = name == "authorization" && !@dpop.nil?
          params = if request.method == "GET"
                     HttpBoundary.parameters(uri.query.to_s, bind_code: bind_code)
                   else
                     HttpBoundary.form(request, @body_limit, bind_code: bind_code)
                   end
          return end_session(request, params) if name == "endSession"
          return authorize(params) if name == "authorization"
          return Response.new(status: 404) unless %w[token introspection revocation deviceAuthorization].include?(name)

          client, method = authenticate(request, params)
          return authorize_device(client, params) if name == "deviceAuthorization"
          return issue(request, client, method, params) if name == "token"

          inspect_token(client, method, params, revoke: name == "revocation")
        end
      rescue StandardError => e
        error = Error.at_boundary(e)
        challenge = %(Basic realm="#{@realm}") if error.code == "invalid_client" && request.header("authorization")
        override = 400 if name == "token" && error.code == "access_denied" && params&.fetch("grant_type", nil) == DEVICE
        HttpBoundary.failure(error, challenge: challenge, status_override: override,
                                    cache: %w[token introspection revocation deviceAuthorization].include?(name))
      end

      # Apply the configured token policy before presenting a consent screen.
      # A replacement scope must be a subset of the original request.
      # @example
      #   kit = Udibo::OAuth2::Testing
      #   users = kit::MemoryUserService.new
      #   clients = kit::MemoryClientService.new
      #   tokens = kit::MemoryTokenStore.new(users: users, clients: clients)
      #   server = Udibo::OAuth2::AuthorizationServer.new(issuer: "https://issuer.example",
      #     clients: clients, tokens: tokens, client_credentials: true)
      #   server.accept_scope(client: Data.define(:id).new("app"), scope: Udibo::OAuth2::Scope.parse("read"))
      def accept_scope(client:, scope:, user: nil)
        decision = @policy.accepted_scope(client: client, user: user, scope: scope)
        return scope if decision == :accept
        return decision if decision.is_a?(Scope) && Scope.satisfied?(granted: scope, required: decision)

        reject!("invalid_scope")
      end

      # Authenticate an OAuth form request and return the registered client
      # and the method that actually ran. This does not authorize a grant.
      # @example
      #   kit = Udibo::OAuth2::Testing
      #   users = kit::MemoryUserService.new
      #   clients = kit::MemoryClientService.new
      #   clients.add(Data.define(:id, :token_endpoint_auth_method).new("app", "none"))
      #   tokens = kit::MemoryTokenStore.new(users: users, clients: clients)
      #   server = Udibo::OAuth2::AuthorizationServer.new(issuer: "https://issuer.example",
      #     clients: clients, tokens: tokens, client_credentials: true)
      #   request = Udibo::OAuth2::Request.new(method: "POST", url: "https://issuer.example/custom",
      #     headers: [["content-type", "application/x-www-form-urlencoded"]], body: "client_id=app")
      #   client, method = server.authenticate_client(request)
      #   raise unless client.id == "app" && method == "none"
      def authenticate_client(request)
        authenticate(request, HttpBoundary.form(request, @body_limit))
      rescue StandardError => e
        raise Error.at_boundary(e)
      end

      private

      def reject!(code, cause = nil)
        raise Error.new(code: code, cause: cause)
      end

      def metadata
        code = @grants.include?("authorization_code")
        flags = { "claims_supported" => @claims_supported, "acr_values" => @acr_values&.any?,
                  "device_authorization" => @devices, "dpop" => @dpop, "scopes_supported" => @scopes,
                  "signing_keys" => @keys, "end_session" => @end_session || @logout,
                  "authorization_code_grant" => code, "challenge_methods" => code }
        # @type var responses: Array[String]
        responses = []
        responses << "code" if code
        values = { "claims_supported" => @claims_supported, "acr_values_supported" => @acr_values,
                   "issuer" => @issuer, "grant_types_supported" => @grants, "scopes_supported" => @scopes&.to_a,
                   "response_types_supported" => responses, "code_challenge_methods_supported" => ["S256"],
                   "prompt_values_supported" => AuthenticationRequest::PROMPTS,
                   "id_token_signing_alg_values_supported" => @keys&.signing_algorithms || [] }
        ENDPOINTS.each do |name, entry|
          field = entry["metadata_field"]
          values[field] = @endpoints.fetch(name) if field
        end
        # @type var document: parameters
        document = {}
        PROTOCOL.fetch("fields").each_with_object(document) do |entry, result|
          next unless entry.fetch("when").all? { |flag| flags[flag] }

          key = entry.fetch("name")
          value = entry.fetch("value") { values.fetch(key) }
          next if key != "response_types_supported" && value.is_a?(Array) && value.empty?

          result[key] = value
        end
      end

      def fixed_answer(fallback)
        yield
      rescue Error => e
        reject!("server_error", e) unless e.exposed?
        fallback
      end

      def authenticate(request, params)
        id, password, method = presented_credentials(request, params)
        client = fixed_answer(nil) { @clients.get_authenticated(id, password&.expose) }
        reject!("invalid_client") unless client && (client.token_endpoint_auth_method == "none") == (method == "none")
        reject!("server_error") unless client.id.is_a?(String) && !client.id.empty?

        # @type var result: authenticated_client
        result = [client, method.freeze]
        result.freeze
      end

      def presented_credentials(request, params)
        headers = request.values("authorization")
        reject!("invalid_request") if headers.size > 1
        basic = /(?:\A|,)[ \t]*basic(?:[ \t]|\z)/i.match?(headers.first.to_s)
        assertion = params.key?("client_assertion") || params.key?("client_assertion_type")
        reject!("invalid_request") if [basic, assertion, params.key?("client_secret")].count(true) > 1

        if basic
          id, password = Basic.parse(headers.first.to_s)
          reject!("invalid_client") unless id && password
          reject!("invalid_request") if params.key?("client_id") && params["client_id"] != id
          method = "client_secret_basic"
        else
          id = params["client_id"]
          secret = params["client_secret"]
          reject!("invalid_client") if Secret.placeholder?(secret)
          password = Secret.new(secret) if secret
          method = "client_secret_post"
        end
        reject!("invalid_client") unless id.is_a?(String) && !id.empty?
        return [id, nil, "none"] unless password && !password.expose.empty?

        [id, password, method]
      end

      def parse_scope(value)
        return unless value

        scope = Scope.parse(value)
        reject!("invalid_scope") if @scopes && !Scope.satisfied?(granted: @scopes, required: scope)
        scope
      rescue ArgumentError
        reject!("invalid_scope")
      end

      def issue(request, client, method, params)
        grant = params["grant_type"]
        reject!("invalid_request") if grant.to_s.empty?
        reject!("unsupported_grant_type") unless @grants.include?(grant)
        reject!("unauthorized_client") unless client.grant_types.include?(grant)
        requested_scope = parse_scope(params["scope"]) unless grant == "authorization_code"
        jkt = @dpop&.verify(request) if request.header("dpop")
        reject!("invalid_dpop_proof") if client.dpop_bound_access_tokens && !jkt
        case grant
        when DEVICE
          device = poll_device(client, params)
          user = device.user
          scope = device.scope
        when EXCHANGE
          return issue_exchange(client, params, jkt, requested_scope)
        when "client_credentials"
          reject!("invalid_client") if method == "none"
          user = @clients.get_user(client)
          scope = requested_scope
        when "password"
          reject!("invalid_request") if params["username"].to_s.empty? || params["password"].to_s.empty?
          reject!("invalid_grant") if Secret.placeholder?(params["password"])
          user = fixed_answer(nil) { @users.get_authenticated(params["username"], params["password"]) }
          reject!("invalid_grant") unless user
          scope = requested_scope
        when "authorization_code"
          code = verify_code(client, method, params, jkt)
          user = code.user
          scope = code.scope
        when "refresh_token"
          current = lookup_refresh(client, params)
          user = current.user
          grant_scope = current.refresh_scope || current.scope
          scope = requested_scope || grant_scope
          reject!("invalid_scope") if scope && !Scope.satisfied?(granted: grant_scope, required: scope)
        else
          user = @extra.fetch(grant).call(client, method, params.except("client_secret").freeze)
          reject!("invalid_grant") unless user
          scope = requested_scope
        end
        scope = accept_scope(client: client, user: user, scope: scope)
        reject!("invalid_grant") if code && !code.challenge && !scope&.include?("openid")
        reject!("invalid_scope") if current && scope && @scopes && !Scope.satisfied?(granted: @scopes, required: scope)
        data = { client: client, user: user, scope: scope }
        source = code || current
        reject!("invalid_grant") if current&.confirmation && current.confirmation&.fetch("jkt") != jkt
        resource = read_resource(params) unless ["password", DEVICE, EXCHANGE].include?(grant)
        reject!("invalid_target") if source && resource && resource != source.resource
        check_resource(client, user, resource, scope, grant) if grant == "client_credentials" || @extra.key?(grant)
        token = build_token(data, source, grant, jkt, resource || source&.resource, source&.actor)
        response = token_response(token, code&.nonce, refreshing: !current.nil?)
        if code || device
          saved = exchange(client, params, token, code, device)
          unless saved.equal?(token)
            reject!("server_error") unless saved.actor == token.actor
            if code && !code.challenge &&
               (nil.equal?(saved.user) || saved.exchanged_from || !saved.scope&.include?("openid"))
              reject!("server_error")
            end
            response = token_response(saved, code&.nonce)
            token = saved
          end
        elsif current
          reject!("invalid_grant") unless @tokens.rotate(current, token)
        else
          Grant.save_issued_token(@tokens, token)
        end
        check_stored_binding(token, jkt, grant) if jkt
        if token.actor
          stored = @tokens.get_token(token.access_token.expose)
          unless stored&.actor == token.actor
            @tokens.revoke(token.access_token.expose)
            reject!("server_error") if stored
            log_failure("A new token was gone when read back: it was revoked, as a replay does, or the token store lost it")
            reject!("invalid_grant")
          end
        end
        response
      end

      def check_stored_binding(token, jkt, grant)
        halves = [token, @tokens.get_token(token.access_token.expose)]
        halves << @tokens.get_refresh_token(token.refresh_token.expose) if token.is_a?(RefreshToken)
        changed = halves.compact.any? { |half| half.confirmation&.dig("jkt") != jkt }
        return unless changed || halves.any?(&:nil?)

        begin
          @tokens.revoke(token.access_token.expose)
        rescue StandardError => e
          log_failure("Could not revoke a token refused for its DPoP binding: #{e.class}")
        end
        reject!("server_error") if changed || !%w[authorization_code refresh_token].include?(grant)
        log_failure("A new token was gone when read back: it was revoked, as a replay does, or the token store lost it")
        reject!("invalid_grant")
      end

      def read_resource(params)
        ResourceIndicator.read(params.fetch("resource", [])) if @resources || @resource_policy
      end

      def check_resource(client, user, value, scope, grant)
        resources = @resources
        reject!("invalid_target") if resources && value && !resources.include?(value)
        policy = @resource_policy
        return unless policy

        decision = policy.call(client: client, user: user, resource: value, scope: scope, grant_type: grant)
        reject!("invalid_target") unless decision == true
      end

      def within_replay_grace?(token, family)
        rotated = token.rotated_at
        return false if @replay_grace.zero? || !rotated

        elapsed = @clock.now - rotated
        elapsed.between?(-300, @replay_grace + 300) &&
          @tokens.within_replay_grace?(token, grace_seconds: @replay_grace) &&
          @tokens.live_refresh_token?(family)
      end

      def revoke_predecessor(client, value, reuse:)
        previous = fixed_answer(nil) { @tokens.get_revoked_refresh_token(value) }
        return unless previous && previous.client.id == client.id

        family = previous.family_id
        return if !family || family.empty?
        return if reuse ? within_replay_grace?(previous, family) : !previous.rotated_at

        revoked = @tokens.revoke_family(family)
        observer = reuse ? @on_token_reuse : @on_rotated_out_revocation
        notify(observer, family_id: family, client: previous.client, user: previous.user, family_revoked: revoked)
      end

      def notify(observer, **event)
        observer&.call(event.freeze)
      rescue StandardError
        log_failure("OAuth observer failed after committed state change")
      end

      def log_failure(message)
        if (logger = @logger)
          logger.error(message)
        else
          warn message
        end
      rescue StandardError
        nil
      end

      def lookup_refresh(client, params)
        value = params["refresh_token"]
        reject!("invalid_request") if value.to_s.empty?
        reject!("invalid_grant") if Secret.placeholder?(value)
        token = fixed_answer(nil) { @tokens.get_refresh_token(value) }
        unless token
          revoke_predecessor(client, value, reuse: true)
          reject!("invalid_grant")
        end
        reject!("invalid_grant") if token.client.id != client.id
        reject!("invalid_grant") if Expiry.stored?(now: @clock.now,
                                                   expires_at: token.refresh_token_expires_at)
        token
      end

      def build_token(data, source, grant, jkt, resource, actor)
        client, user, scope = data.values_at(:client, :user, :scope)
        if grant == EXCHANGE
          reject!("server_error") unless source.is_a?(Token)
          ceiling = Grant.cap_at_family_expiry(source.access_token_expires_at, data[:actor_expiry])
          parent = Crypto.sha256(source.access_token.expose)
        end
        context = source&.authentication_context
        generator = @generator || if client.access_token_format == "jwt"
                                    provider = @keys || raise(Error.new(code: "server_error"))
                                    JwtTokenGenerator.new(issuer: @issuer, signing_keys: provider, clock: @clock,
                                                          audience: client.audience, user_claims: @access_claims)
                                  else
                                    @opaque
                                  end
        refresh = !["client_credentials", EXCHANGE].include?(grant) && @grants.include?("refresh_token") &&
                  client.grant_types.include?("refresh_token")
        reject!("server_error") if refresh && !user
        current = source if source.is_a?(RefreshToken)
        verifier = source.challenge if source.is_a?(AuthorizationCode)
        Grant.new(clock: @clock, policy: @policy, generator: generator, allow_refresh_token: refresh).generate_token(
          client: client, user: user, scope: scope, resource: resource, jkt: jkt, actor: actor, exchanged_from: parent,
          authentication_context: context, family_expires_at: ceiling,
          family_created_at: current ? current.family_created_at || @clock.now : nil,
          refresh_scope: current ? current.refresh_scope || current.scope : scope,
          family_id: current&.family_id, code_verifier_hash: verifier
        )
      end

      def token_response(token, nonce, refreshing: false)
        # @type var result: parameters
        result = { "access_token" => token.access_token.expose, "token_type" => token.confirmation ? "DPoP" : "Bearer" }
        result["issued_token_type"] = ACCESS if token.exchanged_from
        result["expires_in"] = (token.access_token_expires_at - @clock.now).floor if token.access_token_expires_at
        result["scope"] = token.scope.to_s if token.scope&.any?
        result["refresh_token"] = token.refresh_token.expose if token.is_a?(RefreshToken)
        if @keys && !token.exchanged_from && token.user && token.scope&.include?("openid")
          # @type var registered: untyped
          registered = token.client
          alg = registered.id_token_signed_response_alg
          key = @keys&.signing_key(alg)
          reject!("server_error") unless key
          now = @clock.now.to_i
          context = token.authentication_context || {}
          claims = user_claims(token).except("auth_time", "acr", "nonce").merge(context.slice("auth_time", "acr")).merge(
            "iss" => @issuer, "aud" => token.client.id, "sub" => token.user&.id, "iat" => now,
            "exp" => now + DEFAULTS.fetch("access_token_lifetime")
          )
          claims["nonce"] = nonce if nonce
          signed = key.sign(claims)
          if signed.expose.bytesize <= @id_limit
            result["id_token"] = signed.expose
          elsif refreshing
            log_failure("ID token omitted from refresh response because it exceeded max_id_token_bytes")
          else
            reject!("server_error")
          end
        end
        HttpBoundary.json(result)
      end

      def user_claims(token)
        # @type var fields: parameters
        fields = {}
        fields = @claims.call(token.user, token.scope, token.authentication_context) if @claims
        raise TypeError, "expected string-keyed claims" unless fields.is_a?(Hash) && fields.keys.all?(String)

        fields = fields.except("act")
        fields["act"] = token.actor if token.actor
        fields.merge("sub" => token.user&.id)
      end

      def inspect_token(client, method, params, revoke:)
        reject!("invalid_client") if !revoke && method == "none"
        value = params["token"]
        reject!("invalid_request") if value.to_s.empty?
        inactive = revoke ? Response.new(status: 200) : HttpBoundary.json({ "active" => false })
        return inactive if Secret.placeholder?(value)

        fixed_answer(inactive) do
          token = @tokens.get_token(value)
          refresh = !token && @grants.include?("refresh_token")
          token = @tokens.get_refresh_token(value) if refresh
          unless token
            revoke_predecessor(client, value, reuse: false) if revoke && refresh
            return inactive
          end

          if revoke
            return inactive unless token.client.id == client.id

            revoked = @tokens.revoke(value, token_type: refresh ? :refresh_token : :access_token)
            revoke_predecessor(client, value, reuse: false) if refresh && !revoked
            return inactive
          end
          expires = refresh ? token.refresh_token_expires_at : token.access_token_expires_at
          return inactive if Expiry.stored?(now: @clock.now, expires_at: expires)

          if refresh && token.refresh_scope
            token = RefreshToken.new(
              access_token: token.access_token, client: token.client, user: token.user, claims: token.claims,
              access_token_expires_at: token.access_token_expires_at, scope: token.refresh_scope, resource: token.resource,
              actor: token.actor, confirmation: token.confirmation, authentication_context: token.authentication_context,
              exchanged_from: token.exchanged_from, code: token.code, code_verifier_hash: token.code_verifier_hash,
              refresh_token: token.refresh_token, refresh_token_expires_at: token.refresh_token_expires_at,
              family_created_at: token.family_created_at, family_id: token.family_id, rotated_at: token.rotated_at,
              refresh_scope: token.refresh_scope
            )
          end
          return inactive if @can_introspect && !@can_introspect.call(client, token)

          # @type var fields: parameters
          fields = {}
          fields = @extra_claims.call(token) if @extra_claims
          fields = fields.merge("active" => true, "client_id" => token.client.id, "iss" => @issuer,
                                "sub" => token.user&.id, "exp" => expires&.to_i,
                                "scope" => token.scope&.any? ? token.scope.to_s : nil,
                                "token_type" => if refresh
                                                  nil
                                                else
                                                  (token.confirmation ? "DPoP" : "Bearer")
                                                end,
                                "cnf" => token.confirmation, "act" => token.actor, "aud" => token.resource)
          HttpBoundary.json(fields.compact)
        end
      end
    end
  end
end
