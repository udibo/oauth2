# frozen_string_literal: true

module Udibo
  module OAuth2
    # Internal OpenSSL adapter. Algorithms come from trusted configuration.
    # @api private
    class JwsKey
      # One immutable key in a single fetched JWKS. A new document gets
      # new instances, including when it reuses a previous key id.
      class Published < Hash
        def initialize(fields)
          super()
          replace(fields)
          @lock = Mutex.new
          @verifiers = {}
          freeze
        end

        def verifier(algorithm)
          existing = @lock.synchronize { @verifiers[algorithm] }
          return existing if existing

          parsed = JwsKey.new(self, algorithm)
          @lock.synchronize { @verifiers[algorithm] ||= parsed }
        end
      end

      # Signature only. The caller enforces the token profile and expiry.
      def self.verified_parts(token, key, algorithm)
        return unless token.ascii_only?

        parts = token.split(".", -1)
        return unless parts.size == 3 && parts.none?(&:empty?)

        decoded = parts.map { |part| Crypto.decode(part) }
        header = UniqueMembers.object(decoded.fetch(0))
        return unless header["alg"] == algorithm && !header.key?("crit") && !header.key?("b64")
        return if key.key?("kid") && header.key?("kid") && key["kid"] != header["kid"]

        verifier = key.is_a?(Published) ? key.verifier(algorithm) : JwsKey.new(key, algorithm)
        return unless verifier.verify(parts.take(2).join("."), decoded.fetch(2))

        claims = UniqueMembers.object(decoded.fetch(1))
        [header, claims]
      rescue ArgumentError, JSON::ParserError, OpenSSL::OpenSSLError
        nil
      end

      CURVES = { "ES256" => ["P-256", "prime256v1", 32], "ES384" => ["P-384", "secp384r1", 48],
                 "ES512" => ["P-521", "secp521r1", 66] }.freeze
      ML = { "ML-DSA-44" => 17, "ML-DSA-65" => 18, "ML-DSA-87" => 19 }.freeze
      RSA = %w[RS256 RS384 RS512 PS256 PS384 PS512].freeze
      PRIVATE_FIELDS = %w[d p q dp dq qi oth priv].freeze

      def self.ml_identifier(algorithm)
        oid = "2.16.840.1.101.3.4.3.#{ML.fetch(algorithm)}"
        OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::ObjectId.new(oid)])
      end

      # PKCS#8 with a context-specific seed per RFC 9881.
      def self.from_seed(seed, algorithm)
        value = OpenSSL::ASN1::ASN1Data.new(seed, 0, :CONTEXT_SPECIFIC)
        fields = [OpenSSL::ASN1::Integer.new(0), ml_identifier(algorithm), OpenSSL::ASN1::OctetString.new(value.to_der)]
        OpenSSL::PKey.read(OpenSSL::ASN1::Sequence.new(fields).to_der)
      rescue OpenSSL::OpenSSLError
        raise ArgumentError, "ML-DSA requires an OpenSSL 3.5 provider with ML-DSA support", cause: nil
      end

      def initialize(jwk, algorithm, signing: false)
        unless CURVES.key?(algorithm) || RSA.include?(algorithm) || ML.key?(algorithm)
          raise ArgumentError,
                "unsupported algorithm"
        end
        raise ArgumentError, "verify-only key" if signing && !%w[RS256 ES256].include?(algorithm) && !ML.key?(algorithm)
        raise ArgumentError, "algorithm mismatch" unless jwk.fetch("alg", algorithm) == algorithm
        raise ArgumentError, "invalid key use" unless jwk.fetch("use", "sig") == "sig"
        raise ArgumentError, "private key in verifier" if !signing && PRIVATE_FIELDS.intersect?(jwk.keys)
        raise ArgumentError, "nonextractable key" if signing && jwk["ext"] == false

        operation = signing ? "sign" : "verify"
        ops = jwk.fetch("key_ops", [operation])
        unless ops.is_a?(Array) && ops.all?(String) && ops.uniq == ops && ops.include?(operation)
          raise ArgumentError, "invalid key operations"
        end

        @algorithm = algorithm.dup.freeze
        @digest = ML.key?(algorithm) ? nil : "SHA#{algorithm[-3, 3]}"
        @curve = CURVES[algorithm]
        @key = if ML.key?(algorithm)
                 ml(jwk, signing)
               elsif @curve
                 ec(jwk, signing)
               else
                 rsa(jwk, signing)
               end
        raise ArgumentError, "inconsistent key" if signing && !verify("check", sign("check"))
      rescue OpenSSL::OpenSSLError, KeyError, TypeError
        raise ArgumentError, "invalid signing or verification key", cause: nil
      end

      def sign(data)
        signature = @key.sign(@digest, data)
        return signature unless @curve

        OpenSSL::ASN1.decode(signature).value.map do |integer|
          integer.value.to_s(2).rjust(CURVES.fetch(@algorithm)[2], "\0")
        end.join
      end

      def verify(data, signature)
        if @curve
          width = CURVES.fetch(@algorithm)[2]
          return false unless signature.bytesize == width * 2

          halves = [signature.byteslice(0, width), signature.byteslice(width, width)]
          signature = OpenSSL::ASN1::Sequence.new(halves.map do |bytes|
            OpenSSL::ASN1::Integer.new(OpenSSL::BN.new(bytes.to_s, 2))
          end).to_der
        elsif @algorithm.start_with?("PS")
          return @key.verify_pss(@digest, signature, data, salt_length: :digest, mgf1_hash: @digest)
        end
        @key.verify(@digest, signature, data)
      end

      private

      def member(jwk, name, width = nil)
        field = jwk.fetch(name)
        raise ArgumentError, "invalid key member" unless field.is_a?(String) && !field.empty?

        bytes = Crypto.decode(field)
        raise ArgumentError, "invalid key size" if width && bytes.bytesize != width

        bytes
      end

      def ml(jwk, signing)
        raise ArgumentError, "expected AKP" unless jwk["kty"] == "AKP" && jwk["alg"] == @algorithm

        pub = member(jwk, "pub")
        if signing
          key = JwsKey.from_seed(member(jwk, "priv", 32), @algorithm)
          raise ArgumentError, "public key mismatch" unless pub == key.raw_public_key

          key
        else
          fields = [JwsKey.ml_identifier(@algorithm), OpenSSL::ASN1::BitString.new(pub)]
          OpenSSL::PKey.read(OpenSSL::ASN1::Sequence.new(fields).to_der)
        end
      end

      def rsa(jwk, signing)
        raise ArgumentError, "expected RSA" unless jwk["kty"] == "RSA"

        names = signing ? %w[n e d p q dp dq qi] : %w[n e]
        fields = names.map { |name| OpenSSL::ASN1::Integer.new(OpenSSL::BN.new(member(jwk, name), 2)) }
        fields.unshift(OpenSSL::ASN1::Integer.new(0)) if signing
        key = OpenSSL::PKey::RSA.new(OpenSSL::ASN1::Sequence.new(fields).to_der)
        raise ArgumentError, "short RSA modulus" unless (key.n&.num_bits || 0) >= 2048

        key
      end

      def ec(jwk, signing)
        crv, name, width = @curve
        raise ArgumentError, "curve mismatch" unless jwk["kty"] == "EC" && jwk["crv"] == crv

        point = OpenSSL::ASN1::BitString.new("\x04".b + member(jwk, "x", width) + member(jwk, "y", width))
        oid = OpenSSL::ASN1::ObjectId.new(name)
        fields = if signing
                   [OpenSSL::ASN1::Integer.new(1), OpenSSL::ASN1::OctetString.new(member(jwk, "d", width)),
                    OpenSSL::ASN1::ASN1Data.new([oid], 0, :CONTEXT_SPECIFIC),
                    OpenSSL::ASN1::ASN1Data.new([point], 1, :CONTEXT_SPECIFIC)]
                 else
                   [OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::ObjectId.new("id-ecPublicKey"), oid]), point]
                 end
        key = OpenSSL::PKey::EC.new(OpenSSL::ASN1::Sequence.new(fields).to_der)
        key.check_key
        key
      end
    end
    private_constant :JwsKey
  end
end
