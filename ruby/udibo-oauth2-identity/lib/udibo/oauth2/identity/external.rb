# frozen_string_literal: true

module Udibo
  module OAuth2
    module Identity
      # External sign-in failures carry a stable code and operator-safe message.
      class ExternalError < StandardError
        MESSAGES = {
          "configuration" => "Invalid provider configuration or discovery response",
          "provider_error" => "The provider did not return a verifiable identity",
          "invalid_callback" => "Missing or invalid callback parameters",
          "state_mismatch" => "Callback state does not match this sign-in",
          "transient_expired" => "The sign-in is outside its permitted lifetime",
          "nonce_mismatch" => "ID token nonce does not match this sign-in"
        }.freeze
        private_constant :MESSAGES

        # Machine-readable reason for the refusal.
        # @example
        #   Udibo::OAuth2::Identity::ExternalError.new("invalid_callback").code
        attr_reader :code

        # Build a refusal without embedding any provider or credential text.
        # @example
        #   Udibo::OAuth2::Identity::ExternalError.new("provider_error")
        def initialize(code)
          @code = code.dup.freeze
          super(MESSAGES.fetch(code))
        end
      end

      # OAuth and OpenID Connect sign-in. Bind stored attempts to one browser
      # session and take them atomically on callback. Identify users by the
      # provider and subject pair, never by an unverified email.
      class ExternalAuthFlow
        RESERVED = %w[client_secret code_verifier access_token code_challenge code_challenge_method nonce].freeze
        GUID = /\A[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\z/
        MICROSOFT = "https://login.microsoftonline.com"
        TEMPLATE = "#{MICROSOFT}/{tenantid}/v2.0".freeze
        PERSONAL = "9188040d-6c67-4c5b-b112-36a304b66dad"
        private_constant :GUID, :MICROSOFT, :TEMPLATE, :PERSONAL

        SCOPES = {
          "microsoft" => %w[openid email profile],
          "oidc" => %w[openid email profile], "google" => %w[openid email profile], "apple" => %w[name email],
          "oauth2" => %w[profile email], "discord" => %w[identify email], "github" => %w[read:user user:email]
        }.freeze
        private_constant :RESERVED, :SCOPES

        # How the two generic providers send the client secret unless told otherwise.
        AUTH_METHODS = { "oidc" => "client_secret_basic", "oauth2" => "client_secret_post" }.freeze
        private_constant :AUTH_METHODS

        # Ten minutes, measured from start to the callback with the injected clock.
        DEFAULT_MAX_TRANSIENT_AGE_MS = 600_000

        # Extract exact JSON fields only at an encrypted persistence boundary.
        # The returned hash contains plaintext credentials. Never log it.
        # @example
        #   flow = Udibo::OAuth2::Identity::ExternalAuthFlow.new(provider: "github", client_id: "app")
        #   attempt = flow.start(redirect_uri: "https://app.example/callback")
        #   flow.stored_transient(attempt.fetch(:transient)).keys
        def stored_transient(transient)
          raise ArgumentError, "expected a wrapped transient" unless transient.is_a?(Secret)

          restore(transient)
        end

        # Rewrap a trusted record after checking its provider, time and credentials.
        # Caller storage must authenticate the record and consume it atomically.
        # @example
        #   flow = Udibo::OAuth2::Identity::ExternalAuthFlow.new(provider: "github", client_id: "app")
        #   attempt = flow.start(redirect_uri: "https://app.example/callback")
        #   flow.restore_transient(flow.stored_transient(attempt.fetch(:transient)))
        def restore_transient(record)
          unless record.is_a?(Hash) && record.keys.all?(String) &&
                 record.values.all? { |v| v.is_a?(String) || v.is_a?(Integer) || v.nil? }
            raise ArgumentError, "expected a stored transient"
          end

          transient = Secret.new(JSON.generate(record))
          restore(transient)
          transient
        end

        # Pin the provider before sending a browser to it. Generic OAuth requires
        # a mapper returning string-keyed profile members including subject.
        # The mapper receives profile: and tokens: with standard credentials wrapped.
        # For "oidc" and "oauth2", token_endpoint_auth_method chooses how the client
        # secret reaches the token endpoint: "client_secret_basic" sends it only in
        # an HTTP Basic header (the "oidc" default) and "client_secret_post" only in
        # the form (the "oauth2" default). It needs a client_secret.
        # A custom provider implements _ExternalProvider. It must verify the provider
        # response, including any ID token signature, issuer, audience, expiry and nonce.
        # @example
        #   Udibo::OAuth2::Identity::ExternalAuthFlow.new(provider: "oidc", issuer: "https://id.example.org",
        #                                                 client_id: "app")
        def initialize(provider:, client_id:, client_secret: nil, token_endpoint_auth_method: nil, issuer: nil,
                       authorization_endpoint: nil, token_endpoint: nil, userinfo_endpoint: nil, require_iss: false,
                       uses_pkce: false, authorization_params: {}, scopes: nil, scope_separator: " ",
                       max_transient_age_ms: DEFAULT_MAX_TRANSIENT_AGE_MS,
                       apple_client_secret: nil, apple_expires_in: AppleClientSecret::DEFAULT_TTL,
                       team_id: nil, key_id: nil, private_key: nil, azp: "conditional", profile_mapper: nil,
                       audience: nil, discovery_cache: nil, clock: Clock.new, transport: NetHttpTransport.new)
          case provider
          when String
            @adapter = nil
          else
            @adapter = provider
            provider = provider.id
            raise ExternalError, "configuration" if SCOPES.key?(provider) || !text?(provider)
          end
          @provider = provider.dup.freeze
          @client = client_id.dup.freeze
          @secret = client_secret
          @clock = clock
          @transport = transport
          @mapper = profile_mapper
          @max_age = max_transient_age_ms
          @separator = scope_separator.dup.freeze
          @azp = azp.dup.freeze
          @authorization = authorization_params.to_h { |k, v| [k.dup.freeze, v.dup.freeze] }.freeze
          unless (@adapter || SCOPES.key?(provider)) && text?(@client) && text?(@separator)
            raise ExternalError,
                  "configuration"
          end
          raise ExternalError, "configuration" unless @max_age.is_a?(Integer) && @max_age.positive?
          raise ExternalError, "configuration" unless %w[conditional ignore].include?(@azp)
          raise ExternalError, "configuration" unless @authorization.all? { |k, v| text?(k) && v.is_a?(String) }
          raise ExternalError, "configuration" if @secret && (!@secret.is_a?(Secret) || @secret.expose.empty?)

          default_method = AUTH_METHODS[provider]
          if token_endpoint_auth_method &&
             !(default_method && @secret && AUTH_METHODS.value?(token_endpoint_auth_method))
            raise ExternalError, "configuration"
          end

          @basic = provider == "google" || (token_endpoint_auth_method || default_method) == "client_secret_basic"

          adapter = @adapter
          if adapter
            @issuer = endpoint(issuer) if issuer
            raise ExternalError, "configuration" if require_iss && !@issuer

            @scopes = scope_list(scopes || adapter.default_scopes)
            @pkce = adapter.uses_pkce?
            @oidc = adapter.uses_nonce?
            raise ExternalError, "configuration" unless [@pkce, @oidc].all? { |v| [true, false].include?(v) }

            url = endpoint(adapter.authorization_endpoint)
            validate_query(url)
            @fixed = { "authorization_endpoint" => url,
                       "authorization_response_iss_parameter_supported" => require_iss }.freeze
            return
          end

          @scopes = scope_list(scopes || SCOPES.fetch(provider))
          @pkce = %w[oidc github google microsoft discord].include?(provider) || (provider == "oauth2" && uses_pkce)
          @oidc = %w[oidc google apple microsoft].include?(provider)
          @cache = discovery_cache || MemoryDiscoveryCache.new(clock: clock)
          @key_lock = Mutex.new
          @keysets = {}
          case provider
          when "microsoft"
            raise ExternalError, "configuration" unless @secret && @azp == "conditional"
            raise ExternalError, "configuration" unless %w[common organizations].include?(audience) || guid?(audience)

            @audience = audience.to_s.downcase.freeze
            @issuer = "#{MICROSOFT}/#{@audience}/v2.0"
          when "oidc", "google"
            @issuer = endpoint(provider == "google" ? "https://accounts.google.com" : issuer, secure: true)
            raise ExternalError, "configuration" if @issuer.include?("?")
          when "github"
            @issuer = "https://github.com"
            fixed("https://github.com/login/oauth/authorize", "https://github.com/login/oauth/access_token",
                  "https://api.github.com/user")
          when "discord"
            @issuer = "https://discord.com"
            fixed("https://discord.com/api/oauth2/authorize", "https://discord.com/api/oauth2/token",
                  "https://discord.com/api/users/@me", required: true)
          when "apple"
            @issuer = AppleClientSecret::AUDIENCE
            if apple_client_secret
              @apple = apple_client_secret
            else
              raise ExternalError, "configuration" unless team_id && key_id && private_key

              @apple = AppleClientSecret.new(team_id: team_id, key_id: key_id, client_id: @client, private_key: private_key,
                                             expires_in: apple_expires_in, clock: @clock)
            end
            fixed("#{@issuer}/auth/authorize", "#{@issuer}/auth/token", nil, jwks: "#{@issuer}/auth/keys")
          when "oauth2"
            @issuer = endpoint(issuer) if issuer
            raise ExternalError, "configuration" if (require_iss && !@issuer) || !@mapper.respond_to?(:call)

            fixed(authorization_endpoint, token_endpoint, userinfo_endpoint, required: require_iss)
          end
        end

        # Return a sensitive browser URL and a wrapped JSON record for trusted storage.
        # @example
        #   flow = Udibo::OAuth2::Identity::ExternalAuthFlow.new(provider: "github", client_id: "app",
        #                                                        client_secret: Udibo::OAuth2::Secret.new("example"))
        #   flow.start(redirect_uri: "https://app.example.org/callback").keys
        def start(redirect_uri:, scopes: nil, prompt: nil)
          callback = endpoint(redirect_uri, callback: true)
          chosen = scope_list(scopes || @scopes)
          settings = metadata
          uri = URI.parse(settings.fetch("authorization_endpoint"))
          state = random
          nonce = random if @oidc
          verifier = random if @pkce
          query = URI.decode_www_form(uri.query.to_s).to_h.merge(@authorization)
          query.merge!("response_type" => "code", "client_id" => @client, "redirect_uri" => callback,
                       "scope" => chosen.join(@separator), "state" => state)
          query["prompt"] = prompt if prompt
          query["nonce"] = nonce if nonce
          query["response_mode"] = "form_post" if @provider == "apple" && !chosen.empty?
          if verifier
            query["code_challenge"] = Crypto.challenge(Secret.new(verifier))
            query["code_challenge_method"] = "S256"
          end
          uri.query = URI.encode_www_form(query)
          record = { "provider" => @provider, "createdAt" => now_ms, "state" => state, "nonce" => nonce,
                     "redirectUri" => callback, "codeVerifier" => verifier }
          { url: Secret.new(uri.to_s), transient: Secret.new(JSON.generate(record.compact)) }.freeze
        end

        # Finish with the original stored attempt and multi-valued callback parameters.
        # @example
        #   flow = Udibo::OAuth2::Identity::ExternalAuthFlow.new(provider: "github", client_id: "app",
        #                                                        client_secret: Udibo::OAuth2::Secret.new("example"))
        #   attempt = flow.start(redirect_uri: "https://app.example.org/callback")
        #   begin
        #     flow.finish(params: {}, transient: attempt[:transient])
        #   rescue Udibo::OAuth2::Identity::ExternalError => error
        #     raise unless error.code == "invalid_callback"
        #   end
        def finish(params:, transient:)
          record = restore(transient)
          raise ExternalError, "invalid_callback" unless params.is_a?(Hash)

          values = params.transform_values do |value|
            value = value.first if value.is_a?(Array) && value.size == 1
            raise ExternalError, "invalid_callback" unless value.is_a?(String)

            value
          end
          raise ExternalError, "invalid_callback" unless text?(values["state"])
          raise ExternalError, "state_mismatch" unless Secret.new(record.fetch("state")).matches?(values["state"])
          raise ExternalError, "provider_error" if values.key?("error")
          raise ExternalError, "invalid_callback" unless text?(values["code"]) && !Secret.placeholder?(values["code"])

          config = metadata
          required = config["authorization_response_iss_parameter_supported"] == true
          raise ExternalError, "invalid_callback" if values.key?("iss") ? !callback_issuer?(values["iss"]) : required

          adapter = @adapter
          if adapter
            fields = adapter.fetch_profile(client_id: @client, redirect_uri: record.fetch("redirectUri"),
                                           code: Secret.new(values["code"]), issuer: values["iss"],
                                           code_verifier: @pkce ? Secret.new(record.fetch("codeVerifier")) : nil,
                                           nonce: @oidc ? Secret.new(record.fetch("nonce")) : nil)
            return profile(fields.fetch("subject"), fields, {})
          end

          tokens = exchange(config, record, values["code"])
          return openid_profile(config, record, tokens, values["iss"]) if @oidc

          oauth_profile(config, tokens)
        rescue ExternalError
          raise
        rescue StandardError
          raise ExternalError.new("provider_error"), cause: nil
        end

        private

        def text?(value)
          value.is_a?(String) && !value.empty?
        end

        def now_ms
          (@clock.now.to_r * 1000).floor
        end

        def random
          SecureRandom.urlsafe_base64(32)
        end

        def scope_list(values)
          unless values.is_a?(Array) && values.all? { |item| text?(item) && !item.match?(/[[:space:][:cntrl:]]/) }
            raise ExternalError, "configuration"
          end

          values.map { |item| item.dup.freeze }.freeze
        end

        def endpoint(value, secure: false, callback: false)
          raise ExternalError, "configuration" unless text?(value) && !value.match?(/[\\[:cntrl:]]/)

          uri = URI.parse(value)
          raise ExternalError, "configuration" unless uri.is_a?(URI::HTTP) && uri.hostname && !uri.fragment && !uri.userinfo

          host = uri.hostname.to_s.downcase
          local = %w[localhost 127.0.0.1 ::1].include?(host) ||
                  (callback && /\A(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+localhost\z/.match?(host))
          raise ExternalError, "configuration" unless uri.scheme == "https" || (!secure && local)

          value.dup.freeze
        rescue URI::Error
          raise ExternalError.new("configuration"), cause: nil
        end

        def fixed(authorization, token, userinfo, required: false, jwks: nil)
          @fixed = { "authorization_endpoint" => endpoint(authorization), "token_endpoint" => endpoint(token),
                     "userinfo_endpoint" => userinfo && endpoint(userinfo), "jwks_uri" => jwks,
                     "authorization_response_iss_parameter_supported" => required }.freeze
          validate_query(authorization)
        end

        def validate_query(url)
          keys = URI.decode_www_form(URI.parse(url).query.to_s).map(&:first)
          raise ExternalError, "configuration" if RESERVED.intersect?(keys + @authorization.keys)
        end

        def restore(transient)
          row = parse(transient.expose)
          raise ExternalError, "configuration" unless row.is_a?(Hash) && row["provider"] == @provider
          raise ExternalError, "configuration" unless text?(row["state"]) && (!@pkce || text?(row["codeVerifier"]))
          raise ExternalError, "configuration" if @oidc && !text?(row["nonce"])

          %w[state nonce codeVerifier].each do |key|
            next if row[key].nil?

            raise ExternalError, "configuration" unless text?(row[key]) && !Secret.placeholder?(row[key])
          end
          endpoint(row["redirectUri"], callback: true)
          created = row["createdAt"]
          unless created.is_a?(Integer) && (now_ms - created).between?(0, @max_age - 1)
            raise ExternalError, "transient_expired"
          end

          row
        end

        def guid?(value)
          value.is_a?(String) && GUID.match?(value)
        end

        def allowed_directory?(tid)
          directory = tid.downcase
          @audience == "common" || @audience == directory || (@audience == "organizations" && directory != PERSONAL)
        end

        def callback_issuer?(issuer)
          return issuer == @issuer unless @provider == "microsoft"

          tid = issuer.delete_prefix("#{MICROSOFT}/").delete_suffix("/v2.0")
          guid?(tid) && allowed_directory?(tid) && issuer == "#{MICROSOFT}/#{tid}/v2.0"
        end

        def validate_document(data)
          expected = @provider == "microsoft" && !guid?(@audience) ? TEMPLATE : @issuer
          raise ExternalError, "configuration" unless data["issuer"] == expected

          %w[authorization_endpoint token_endpoint jwks_uri].each { |key| endpoint(data[key], secure: true) }
          endpoint(data["userinfo_endpoint"], secure: true) if data["userinfo_endpoint"] && @provider != "microsoft"
          validate_query(data.fetch("authorization_endpoint"))
          data
        end

        def metadata
          fixed = @fixed
          return fixed if fixed

          # Keep template documents out of generic discovery. Recheck cache hits too.
          microsoft = @provider == "microsoft"
          entry = @cache.resolve(microsoft ? "#{@issuer}#microsoft" : @issuer) do
            unless microsoft
              uri = URI.parse(@issuer)
              uri.path = "/.well-known/oauth-authorization-server#{uri.path.to_s.delete_suffix('/')}"
              reply = request(uri.to_s)
            end
            if !reply || reply.status == 404
              reply = request("#{@issuer.delete_suffix('/')}/.well-known/openid-configuration")
            end
            validate_document(object(reply))
          end
          validate_document(entry.metadata)
        rescue StandardError
          raise ExternalError.new("configuration"), cause: nil
        end

        def request(url, form: nil, authorization: nil, limit: 65_536)
          # @type var headers: Udibo::OAuth2::headers
          headers = [["accept", "application/json"]]
          headers << ["authorization", authorization] if authorization
          headers << ["content-type", "application/x-www-form-urlencoded"] if form
          outgoing = Request.new(method: form ? "POST" : "GET", url: url, headers: headers,
                                 body: form ? URI.encode_www_form(form) : "")
          @transport.call(outgoing, timeout: 10, max_bytes: limit)
        rescue StandardError
          raise ExternalError.new("provider_error"), cause: nil
        end

        def parse(bytes)
          text = bytes.dup.force_encoding(Encoding::UTF_8)
          raise ExternalError, "provider_error" unless text.valid_encoding?

          JSON.parse(text, object_class: UniqueMembers, allow_duplicate_key: false, freeze: true, max_nesting: 64)
        rescue JSON::ParserError
          raise ExternalError.new("provider_error"), cause: nil
        end

        def object(reply)
          raise ExternalError, "provider_error" unless reply.status.between?(200, 299)

          data = parse(reply.body)
          raise ExternalError, "provider_error" unless data.is_a?(Hash)

          data
        end

        def exchange(config, record, code)
          form = { "grant_type" => "authorization_code", "code" => code, "redirect_uri" => record.fetch("redirectUri") }
          form["code_verifier"] = record.fetch("codeVerifier") if @pkce
          if @basic && @secret
            authorization = Basic.encode(@client, @secret)
          else
            form["client_id"] = @client
            form["client_secret"] = @secret.expose if @secret
            if @provider == "apple"
              secret = @apple&.call
              raise ExternalError, "configuration" unless secret.is_a?(Secret) && !secret.expose.empty?

              form["client_secret"] = secret.expose
            end
          end
          data = object(request(config.fetch("token_endpoint"), form: form, authorization: authorization))
          raise ExternalError, "provider_error" if Secret.placeholder?(data["access_token"])

          if data.key?("error") || (!%w[apple microsoft].include?(@provider) && !text?(data["access_token"]))
            raise ExternalError, "provider_error"
          end

          data
        end
      end
    end
  end
end
