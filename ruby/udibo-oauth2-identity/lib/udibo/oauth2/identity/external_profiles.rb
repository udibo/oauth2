# frozen_string_literal: true

module Udibo
  module OAuth2
    module Identity
      # Provider-specific profile mapping and verified OpenID Connect claims.
      class ExternalAuthFlow
        PROTECTED = %w[iss aud azp exp iat nbf nonce sub at_hash c_hash s_hash auth_time acr amr sid jti cnf sub_jwk events
                       __proto__ constructor prototype email email_verified].freeze
        private_constant :PROTECTED

        private

        def profile(subject, fields, raw)
          raise ExternalError, "provider_error" unless text?(subject)

          # @type var output: Hash[Symbol, untyped]
          output = { provider: @provider, subject: subject.dup.freeze, raw: raw.freeze,
                     email_verified: fields["email_verified"] == true }
          %w[email name given_name family_name picture].each do |name|
            value = fields[name]
            output[name.to_sym] = value.is_a?(String) ? value.dup.freeze : nil
          end
          output.freeze
        end

        def oauth_profile(config, tokens)
          url = config["userinfo_endpoint"]
          authorization = "Bearer #{tokens.fetch('access_token')}"
          data = url ? object(request(url, authorization: authorization)) : tokens
          case @provider
          when "github" then github(data, authorization)
          when "discord" then discord(data)
          else
            fields = @mapper.call(data)
            profile(fields.fetch("subject"), fields, url ? data : {})
          end
        end

        def github(user, authorization)
          identifier = user["id"]
          valid = (identifier.is_a?(Integer) && identifier.positive?) ||
                  (identifier.is_a?(String) && /\A[1-9][0-9]*\z/.match?(identifier))
          raise ExternalError, "provider_error" unless valid

          reply = request("https://api.github.com/user/emails", authorization: authorization)
          emails = parse(reply.body) if reply.status.between?(200, 299)
          raw = user
          if emails.is_a?(Array)
            raw = user.merge("emails" => emails)
            choices = emails.select { |item| item.is_a?(Hash) && text?(item["email"]) }
            chosen = choices.find { |item| item["primary"] == true } ||
                     choices.find { |item| item["verified"] == true } || choices.first
          end
          fields = { "email" => chosen ? chosen["email"] : user["email"], "email_verified" => chosen && chosen["verified"],
                     "name" => user["name"], "picture" => user["avatar_url"] }
          profile(identifier.to_s, fields, raw)
        end

        def discord(user)
          identifier = user["id"]
          avatar = user["avatar"]
          if text?(identifier) && /\A[0-9]+\z/.match?(identifier) &&
             text?(avatar) && /\A(?:a_)?[a-f0-9]{32}\z/.match?(avatar)
            extension = avatar.start_with?("a_") ? "gif" : "png"
            picture = "https://cdn.discordapp.com/avatars/#{identifier}/#{avatar}.#{extension}"
          end
          name = text?(user["global_name"]) ? user["global_name"] : user["username"]
          fields = { "name" => name, "picture" => picture, "email" => user["email"], "email_verified" => user["verified"] }
          profile(identifier, fields, user)
        end

        def apple_secret
          key = OpenSSL::PKey.read(@private_key.expose, "")
          unless key.is_a?(OpenSSL::PKey::EC) && key.group&.curve_name == "prime256v1" && key.private?
            raise ExternalError, "configuration"
          end

          now = @clock.now.to_i
          header = { alg: "ES256", kid: @kid, typ: "JWT" }
          payload = { sub: @client, iss: @team, aud: @issuer, iat: now, exp: now + 300 }
          input = [header, payload].map { |data| Crypto.base64url(JSON.generate(data)) }.join(".")
          signature = OpenSSL::ASN1.decode(key.sign(OpenSSL::Digest.new("SHA256"), input))
          raw = signature.value.map { |number| number.value.to_s(2).rjust(32, "\0") }.join
          "#{input}.#{Crypto.base64url(raw)}"
        rescue OpenSSL::OpenSSLError
          raise ExternalError.new("configuration"), cause: nil
        end

        def openid_profile(config, record, tokens)
          token = tokens["id_token"]
          raise ExternalError, "provider_error" unless text?(token) && token.bytesize <= 16_384

          header = parse(Crypto.decode(token.partition(".").first))
          raise ExternalError, "provider_error" unless header.is_a?(Hash) && !header.key?("crit") && !header.key?("b64")

          algorithm = header["alg"]
          if @provider == "apple"
            raise ExternalError, "provider_error" unless algorithm == "RS256" && text?(header["kid"])
          else
            raise ExternalError, "provider_error" unless %w[ES256 RS256].include?(algorithm)
          end
          type = header.fetch("typ", "JWT")
          raise ExternalError, "provider_error" unless text?(type) && %w[jwt application/jwt].include?(type.downcase(:ascii))
          raise ExternalError, "provider_error" if header.key?("kid") && !text?(header["kid"])

          leeway = DEFAULTS.fetch("id_token_clock_tolerance")
          keys = signing_keys(config.fetch("jwks_uri"), header["kid"])
          # @type var claims: Hash[String, untyped]?
          claims = nil
          keys.each do |key|
            claims = Jwt.verify(token, key: key, algorithm: algorithm, clock: @clock, skew_seconds: leeway)
            break if claims
          end
          raise ExternalError, "provider_error" unless claims

          validate_claims(claims, record["nonce"], tokens["access_token"], leeway)
          merged = merge_userinfo(claims, config["userinfo_endpoint"], tokens["access_token"])
          fields = merged
          fields = merged.merge("email_verified" => true) if @provider == "apple" && merged["email_verified"] == "true"
          profile(merged["sub"], fields, merged)
        end

        def signing_keys(url, kid)
          @key_lock.synchronize do
            now = now_ms
            cached = @keysets[url]
            if cached
              age = now - cached[:loaded_at]
              if age.between?(0, 3_599_999)
                keys = candidates(cached[:keys], kid)
                return keys unless keys.empty?
              end
              raise ExternalError, "provider_error" if now - cached[:attempt] < 30_000
            end
            # @type var empty: Array[Hash[String, untyped]]
            empty = []
            @keysets[url] = cached ? cached.merge(attempt: now) : { loaded_at: now, attempt: now, keys: empty }
            data = object(request(url, limit: DEFAULTS.fetch("max_key_set_bytes")))
            keys = data.fetch("keys")
            raise ExternalError, "provider_error" unless keys.is_a?(Array) && keys.all?(Hash)

            @keysets[url] = { loaded_at: now_ms, attempt: now_ms, keys: keys }
            candidates(keys, kid)
          end
        end

        def candidates(keys, kid)
          keys.select { |key| !kid || key["kid"] == kid }
        end

        def validate_claims(claims, nonce, access, leeway)
          latest = @clock.now.to_i + leeway
          valid = claims["iss"] == @issuer && text?(claims["sub"]) && claims["exp"].is_a?(Numeric)
          %w[iat nbf].each do |field|
            next if field == "nbf" && !claims.key?(field)

            time = claims[field]
            valid &&= time.is_a?(Numeric) && time.finite? && time <= latest
          end
          audience = claims["aud"]
          audience = [audience] if audience.is_a?(String)
          raise ExternalError, "provider_error" unless valid && audience.is_a?(Array) && audience.all?(String) &&
                                                       audience.include?(@client)

          if @azp != "ignore" && (claims.key?("azp") || audience.size > 1) && claims["azp"] != @client
            raise ExternalError, "provider_error"
          end
          raise ExternalError, "nonce_mismatch" unless text?(claims["nonce"]) && Secret.new(nonce).matches?(claims["nonce"])
          return unless claims.key?("at_hash")

          raise ExternalError, "provider_error" unless access && text?(access) && text?(claims["at_hash"])

          expected = Crypto.base64url(OpenSSL::Digest::SHA256.digest(access).byteslice(0, 16).to_s)
          raise ExternalError, "provider_error" unless Secret.new(expected).matches?(claims["at_hash"])
        end

        def merge_userinfo(claims, endpoint, access)
          return claims unless endpoint && text?(access)

          begin
            info = object(request(endpoint, authorization: "Bearer #{access}"))
          rescue ExternalError
            return claims
          end
          raise ExternalError, "provider_error" unless info["sub"] == claims["sub"]

          merged = claims.to_h.merge(info.except(*PROTECTED))
          address = info["email"]
          if text?(address)
            merged["email"] = address
            if address != claims["email"] || info.key?("email_verified")
              merged["email_verified"] = info["email_verified"] == true
            end
          end
          merged
        end
      end
    end
  end
end
