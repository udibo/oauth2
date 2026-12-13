# frozen_string_literal: true

module Udibo
  module OAuth2
    module Identity
      # Internal WebAuthn verification. Refusals never include client-controlled text.
      class WebAuthn
        COSE = { "EdDSA" => -8, "ES256" => -7, "RS256" => -257,
                 "ML-DSA-44" => -48, "ML-DSA-65" => -49, "ML-DSA-87" => -50 }.freeze
        ML_LENGTH = { -48 => 1312, -49 => 1952, -50 => 2592 }.freeze

        def initialize(rp_id, origins, top_origins, verification, algorithms)
          @rp_hash = OpenSSL::Digest::SHA256.digest(rp_id)
          @origins = origins
          @top = top_origins
          @required = verification == "required"
          @algorithms = algorithms
        end

        def registration(response, challenge)
          inner, = client(response, challenge, "create")
          reader = Cbor.new(field(inner["attestationObject"]), minimal: false)
          object = reader.item
          reader.finish
          raise ArgumentError unless object.is_a?(Hash) && object["attStmt"].is_a?(Hash)
          raise ArgumentError unless object["fmt"].is_a?(String) && object["fmt"].encoding == Encoding::UTF_8

          result = parse(binary(object["authData"]))
          raise ArgumentError unless result[:credential_id] == response["id"]

          algorithm, = key(result.fetch(:public_key))
          raise ArgumentError unless @algorithms.include?(algorithm)

          transports = inner.fetch("transports", [])
          raise ArgumentError unless transports.is_a?(Array) && transports.all?(String)

          result[:transports] = transports.select { |value| value.bytesize.between?(1, 32) }.first(8).map(&:freeze).freeze
          result
        rescue ArgumentError, KeyError, TypeError, OpenSSL::OpenSSLError, JSON::ParserError
          nil
        end

        def assertion(response, challenge, stored)
          inner, raw = client(response, challenge, "get")
          check_handle(inner, stored.fetch(:user_id))

          data = field(inner["authenticatorData"])
          result = parse(data)
          raise ArgumentError if result.key?(:credential_id) || result[:multi_device] != stored[:multi_device]

          signature = field(inner["signature"])
          signed = data + OpenSSL::Digest::SHA256.digest(raw)
          algorithm, verifier = key(stored.fetch(:public_key))
          valid = if algorithm == "EdDSA"
                    verifier.verify(nil, signature, signed)
                  else
                    verifier.verify(signed, algorithm == "ES256" ? der(signature) : signature)
                  end
          result if valid == true
        rescue ArgumentError, KeyError, TypeError, OpenSSL::OpenSSLError, JSON::ParserError
          nil
        end

        def parse(data)
          reader = Cbor.new(data)
          raise ArgumentError unless reader.take(32) == @rp_hash

          flags = reader.take(1).getbyte(0).to_i
          verified = flags.anybits?(4)
          raise ArgumentError if flags.nobits?(1) || (@required && !verified) || flags & 24 == 16

          result = { sign_count: reader.take(4).unpack1("N"), user_verified: verified,
                     multi_device: flags.anybits?(8), backed_up: flags.anybits?(16) }
          if flags.anybits?(64)
            result[:aaguid] = reader.take(16).unpack("H8H4H4H4H12").join("-")
            length = reader.take(2).unpack1("n").to_i
            raise ArgumentError unless length.between?(1, 1023)

            result[:credential_id] = Crypto.base64url(reader.take(length)).freeze
            result[:public_key] = reader.encoded_item.freeze
          end
          raise ArgumentError if flags.anybits?(128) && !reader.item.is_a?(Hash)

          reader.finish
          result
        end

        private

        def check_handle(inner, user_id)
          handle = inner.fetch("userHandle", ABSENT)
          raise ArgumentError unless handle.equal?(ABSENT) || handle == "" || field(handle) == user_id.b
        end

        def field(value)
          raise ArgumentError unless value.is_a?(String) && value.bytesize.between?(1, 65_536)

          Crypto.decode(value)
        end

        def binary(value, length = nil)
          raise ArgumentError unless value.is_a?(String) && value.encoding == Encoding::BINARY && !value.empty?
          raise ArgumentError if length && value.bytesize != length

          value
        end

        def truthy?(value)
          ![nil, false, "", 0].include?(value) && value != 0.0
        end

        def client(response, challenge, ceremony)
          raise ArgumentError unless response.is_a?(Hash) && response["type"] == "public-key"
          raise ArgumentError unless response["id"] == response["rawId"]

          field(response["id"])
          inner = response.fetch("response")
          raise ArgumentError unless inner.is_a?(Hash)

          raw = field(inner["clientDataJSON"]).force_encoding(Encoding::UTF_8)
          raise ArgumentError unless raw.valid_encoding? && !raw.start_with?("\uFEFF")

          data = JSON.parse(raw, object_class: UniqueMembers, allow_duplicate_key: false, max_nesting: 64)
          raise ArgumentError unless data.is_a?(Hash) && data["type"] == "webauthn.#{ceremony}"
          raise ArgumentError unless data["challenge"] == challenge && @origins.include?(data["origin"])

          cross = truthy?(data["crossOrigin"])
          top = data["topOrigin"]
          raise ArgumentError if (cross || truthy?(top)) && !(cross && @top.include?(top))

          binding = data["tokenBinding"]
          if truthy?(binding)
            statuses = ["present", "supported", ceremony == "create" ? "not-supported" : "notSupported"]
            raise ArgumentError unless binding.is_a?(Hash) && statuses.include?(binding["status"])
          end
          [inner, raw]
        end

        def key(raw)
          reader = Cbor.new(raw)
          cose = reader.item
          reader.finish
          raise ArgumentError unless cose.is_a?(Hash) && cose[3].is_a?(Integer)

          algorithm = COSE.key(cose[3])
          raise ArgumentError unless algorithm

          case algorithm
          when "EdDSA"
            raise ArgumentError unless cose[1] == 1 && cose[-1] == 6

            prefix = ["302a300506032b6570032100"].pack("H*")
            return [algorithm, OpenSSL::PKey.read(prefix + binary(cose[-2], 32))]
          when "ES256"
            raise ArgumentError unless cose[1] == 2 && cose[-1] == 1

            jwk = { "kty" => "EC", "crv" => "P-256", "x" => Crypto.base64url(binary(cose[-2], 32)),
                    "y" => Crypto.base64url(binary(cose[-3], 32)) }
          when "RS256"
            modulus = binary(cose[-1])
            exponent = binary(cose[-2])
            raise ArgumentError unless cose[1] == 3 && OpenSSL::BN.new(modulus, 2).num_bits.between?(2048, 8192)
            raise ArgumentError unless exponent.bytesize <= 8 && exponent.unpack1("H*").to_s.to_i(16).odd? &&
                                       exponent.unpack1("H*").to_s.to_i(16) >= 3

            jwk = { "kty" => "RSA", "n" => Crypto.base64url(modulus), "e" => Crypto.base64url(exponent) }
          else
            raise ArgumentError unless cose[1] == 7

            jwk = { "kty" => "AKP", "alg" => algorithm,
                    "pub" => Crypto.base64url(binary(cose[-1], ML_LENGTH.fetch(cose[3]))) }
          end
          [algorithm, JwsKey.new(jwk, algorithm)]
        end

        def der(signature)
          raise ArgumentError unless signature.bytesize.between?(8, 72)

          sequence = OpenSSL::ASN1.decode(signature)
          raise ArgumentError unless sequence.is_a?(OpenSSL::ASN1::Sequence) && sequence.value.size == 2
          raise ArgumentError unless sequence.to_der == signature

          sequence.value.map do |number|
            raise ArgumentError unless number.is_a?(OpenSSL::ASN1::Integer) && number.value.to_i.positive?
            raise ArgumentError unless number.value.to_i.bit_length <= 256

            number.value.to_s(2).rjust(32, "\0")
          end.join
        end
      end
      private_constant :WebAuthn
    end
  end
end
