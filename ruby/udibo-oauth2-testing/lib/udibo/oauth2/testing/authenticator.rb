# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # Software authenticator for testing WebAuthn ceremonies without a browser.
      # Private keys never appear in the credential list.
      class TestPasskeyAuthenticator
        ALGORITHMS = { "ES256" => -7, "EdDSA" => -8, "ML-DSA-44" => -48, "ML-DSA-65" => -49, "ML-DSA-87" => -50 }.freeze
        private_constant :ALGORITHMS

        # Set browser origin, supported key types and device capabilities.
        # @example
        #   Udibo::OAuth2::Testing::TestPasskeyAuthenticator.new(origin: "https://example.org")
        def initialize(origin:, algorithms: ["ES256"], user_verified: true, synced: true, count_signatures: false)
          raise ArgumentError unless algorithms.any? && (algorithms - ALGORITHMS.keys).empty?

          @algorithms = algorithms.map { |name| ALGORITHMS.fetch(name) }.freeze
          @origin = origin.dup.freeze
          @verified = user_verified
          @synced = synced
          @count = count_signatures
          @lock = Mutex.new
          @held = []
        end

        # Snapshot the id, relying party, user handle, algorithm and signature counter.
        # @example
        #   Udibo::OAuth2::Testing::TestPasskeyAuthenticator.new(origin: "https://example.org").credentials
        def credentials
          @lock.synchronize { @held.map { |entry| entry.except(:key).freeze }.freeze }
        end

        # Create a credential in response to registration options.
        # @example
        #   device = Udibo::OAuth2::Testing::TestPasskeyAuthenticator.new(origin: "https://example.org")
        #   device.register({"rp"=>{"id"=>"example.org"}, "user"=>{"id"=>"YQ"}, "challenge"=>"Yg",
        #                    "pubKeyCredParams"=>[{"alg"=>-7}]})
        def register(options, algorithm: nil, cose_algorithm: nil, attestation: nil, **browser)
          rp = options.fetch("rp").fetch("id").dup.freeze
          handle = options.fetch("user").fetch("id").dup.freeze
          offered = options.fetch("pubKeyCredParams").map { |param| param.fetch("alg") }
          selected = offered.find { |alg| @algorithms.include?(alg) }
          name = algorithm || ALGORITHMS.key(selected)
          raise ArgumentError, "no supported algorithm" unless name && ALGORITHMS.key?(name)

          key, cose = generate(name, cose_algorithm || ALGORITHMS.fetch(name))
          raw = SecureRandom.random_bytes(16)
          id = Crypto.base64url(raw).freeze
          counter = @count ? 1 : 0
          data = header(rp, counter, @verified, @synced, true) + ("\0".b * 16) + [raw.bytesize].pack("n") + raw + cbor(cose)
          client = client_data("webauthn.create", options, **browser)
          object = cbor({ "fmt" => attestation ? attestation.fetch(:format) : "none",
                          "attStmt" => attestation ? attestation.fetch(:statement) : Hash.new(nil), "authData" => data.b })
          @lock.synchronize do
            @held << { credential_id: id, rp_id: rp, user_handle: handle, sign_count: counter,
                       algorithm: name.dup.freeze, key: key }
          end
          response(id, client, { "attestationObject" => Crypto.base64url(object), "transports" => %w[internal hybrid] })
        end

        # Sign a challenge using a credential belonging to this relying party.
        # @example
        #   device = Udibo::OAuth2::Testing::TestPasskeyAuthenticator.new(origin: "https://example.org")
        #   device.register({"rp"=>{"id"=>"example.org"}, "user"=>{"id"=>"YQ"}, "challenge"=>"Yg",
        #                    "pubKeyCredParams"=>[{"alg"=>-7}]})
        #   device.authenticate({"rpId"=>"example.org", "challenge"=>"Yw"})
        def authenticate(options, credential_id: nil, sign_count: nil, synced: @synced, user_verified: @verified, **browser)
          allowed = options.fetch("allowCredentials", Array.new(0)).map { |item| item.fetch("id") }
          rp = options.fetch("rpId")
          client = client_data("webauthn.get", options, **browser)
          @lock.synchronize do
            row = @held.find do |entry|
              id = entry[:credential_id]
              entry[:rp_id] == rp && (credential_id ? credential_id == id : allowed.empty? || allowed.include?(id))
            end
            raise ArgumentError, "no matching test passkey" unless row

            row[:sign_count] += 1 if @count
            data = header(rp, sign_count || row[:sign_count], user_verified, synced, false)
            digest = row[:algorithm] == "ES256" ? "SHA256" : nil
            signature = row[:key].sign(digest, data + OpenSSL::Digest::SHA256.digest(client))
            response(row[:credential_id], client, { "authenticatorData" => Crypto.base64url(data),
                                                    "signature" => Crypto.base64url(signature),
                                                    "userHandle" => row[:user_handle] })
          end
        end

        private

        def response(id, client, fields)
          { "id" => id, "rawId" => id, "type" => "public-key", "clientExtensionResults" => {},
            "authenticatorAttachment" => "platform",
            "response" => fields.merge("clientDataJSON" => Crypto.base64url(client)) }
        end

        def client_data(type, options, origin: @origin, cross_origin: nil, top_origin: nil)
          JSON.generate({ type: type, challenge: options.fetch("challenge"), origin: origin,
                          crossOrigin: cross_origin, topOrigin: top_origin }.compact)
        end

        def header(rp_id, count, verified, synced, registration)
          flags = 1 | (verified ? 4 : 0) | (synced ? 24 : 0) | (registration ? 64 : 0)
          OpenSSL::Digest::SHA256.digest(rp_id) + [flags, count].pack("CN")
        end

        def generate(name, alg)
          if name == "ES256"
            key = OpenSSL::PKey::EC.generate("prime256v1")
            point = (key.public_key or raise ArgumentError).to_octet_string(:uncompressed)
            return [key, { 1 => 2, 3 => alg, -1 => 1, -2 => point.byteslice(1, 32), -3 => point.byteslice(33, 32) }]
          end

          other = OpenSSL::PKey.generate_key(name == "EdDSA" ? "ED25519" : name)
          bytes = OpenSSL::ASN1.decode(other.public_to_der).value.fetch(1).value.b
          cose = name == "EdDSA" ? { 1 => 1, 3 => alg, -1 => 6, -2 => bytes } : { 1 => 7, 3 => alg, -1 => bytes }
          [other, cose]
        end

        def prefix(major, value)
          tag = major << 5
          return [tag + value].pack("C") if value < 24
          return [tag + 24, value].pack("CC") if value <= 255
          raise ArgumentError if value > 65_535

          [tag + 25, value].pack("Cn")
        end

        def cbor(item)
          case item
          when Integer then item.negative? ? prefix(1, -1 - item) : prefix(0, item)
          when String then prefix(item.encoding == Encoding::BINARY ? 2 : 3, item.bytesize) + item.b
          when Hash then prefix(5, item.size) + item.map { |key, value| cbor(key) + cbor(value) }.join
          else raise ArgumentError, "unsupported CBOR value"
          end
        end
      end
    end
  end
end
