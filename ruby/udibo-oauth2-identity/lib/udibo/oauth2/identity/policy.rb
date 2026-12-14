# frozen_string_literal: true

module Udibo
  module OAuth2
    # Account services and optional sign-up checks.
    module Identity
      # Length constraints and application validators for new passwords.
      class PasswordPolicy
        # Count UTF-16 code units. Validators receive a Secret and return nil or a public issue.
        # @example
        #   Udibo::OAuth2::Identity::PasswordPolicy.new(min_length: 12)
        def initialize(min_length: 8, max_length: 256, validators: [])
          unless min_length.is_a?(Integer) && max_length.is_a?(Integer) && min_length >= 0 && max_length >= min_length
            raise ArgumentError, "invalid password length limits"
          end
          unless validators.is_a?(Array) && validators.all? { |fn| callable?(fn) }
            raise ArgumentError, "expected callable validators"
          end

          @min = min_length
          @max = max_length
          @validators = validators.dup.freeze
          freeze
        end

        def callable?(validator)
          validator.respond_to?(:call)
        end
        private :callable?

        # Collect all policy issues. A validator must never return the password in an issue.
        # @example
        #   Udibo::OAuth2::Identity::PasswordPolicy.new.check(Udibo::OAuth2::Secret.new("example"))
        def check(password)
          raise ArgumentError, "expected a Secret" unless password.is_a?(Secret)

          length = password.expose.encode(Encoding::UTF_16LE).bytesize / 2
          # @type var issues: Array[String]
          issues = []
          issues << "Password must be at least #{@min} characters." if length < @min
          issues << "Password must be at most #{@max} characters." if length > @max
          @validators.each do |validator|
            issue = validator.call(password)
            next if issue.nil? || issue == ""

            raise TypeError, "invalid password policy result" unless issue.is_a?(String)

            issues << issue.dup.freeze
          end
          { ok: issues.empty?, issues: issues.freeze }.freeze
        end

        # Raise weak_password on a refusal or a failed application validator.
        # @example
        #   Udibo::OAuth2::Identity::PasswordPolicy.new.check!(Udibo::OAuth2::Secret.new("example-password"))
        def check!(password)
          raise Error, "weak_password" unless check(password).fetch(:ok)
        rescue Error
          raise
        rescue StandardError
          raise Error, "weak_password"
        end
      end

      # Verify an optional challenge. A missing token always fails when a provider is configured.
      # @example
      #   provider = Object.new
      #   def provider.verify(token, context) = {success: false}
      #   Udibo::OAuth2::Identity.verify_captcha(provider: provider, token: nil, fail_open: false)
      def self.verify_captcha(provider:, token:, context: {}, fail_open: false)
        raise ArgumentError, "invalid outage policy" unless [true, false].include?(fail_open)
        return { decision: :pass, challenged: false, degraded: false }.freeze if nil.equal?(provider)
        raise ArgumentError, "invalid challenge provider" unless provider
        unless token.is_a?(Secret) && !token.expose.empty?
          return { decision: :fail, challenged: true, degraded: false }.freeze
        end

        begin
          answer = provider.verify(token, context)
        rescue StandardError
          return { decision: fail_open ? :pass : :fail, challenged: true, degraded: true }.freeze
        end
        accepted = answer.is_a?(Hash) && answer[:success] == true
        score = answer[:score] if answer.is_a?(Hash) && answer[:score].is_a?(Numeric) && answer[:score].finite?
        { decision: accepted ? :pass : :fail, challenged: true, degraded: false, score: score }.compact.freeze
      end

      # A k-anonymous range check. Only a five-digit digest prefix goes to the provider.
      # SHA-1 here selects a provider range and is never used to store a password.
      class BreachedPasswordValidator
        include Protection

        # Set the minimum match count and bound the HTTPS request.
        # @example
        #   Udibo::OAuth2::Identity::BreachedPasswordValidator.new(threshold: 1, fail_open: false)
        def initialize(threshold: 1, base_url: "https://api.pwnedpasswords.com/range/", timeout: 3,
                       max_response_bytes: 1_048_576, transport: NetHttpTransport.new, events: nil, fail_open: false)
          endpoint = URI.parse(base_url)
          unless endpoint.is_a?(URI::HTTPS) && endpoint.host && !endpoint.userinfo && !endpoint.query && !endpoint.fragment
            raise ArgumentError, "invalid range endpoint"
          end
          unless [threshold, max_response_bytes].all? { |n| n.is_a?(Integer) && n.positive? } &&
                 timeout.is_a?(Numeric) && timeout.finite? && timeout.positive? && [true, false].include?(fail_open)
            raise ArgumentError, "invalid range check settings"
          end

          @base = base_url.delete_suffix("/").freeze
          @threshold = threshold
          @timeout = timeout
          @limit = max_response_bytes
          @transport = transport
          @events = events
          @fail_open = fail_open
        end

        # Return a public policy issue when the password cannot be accepted.
        # @example
        #   transport = ->(*, **) { Udibo::OAuth2::Response.new(status: 503) }
        #   check = Udibo::OAuth2::Identity::BreachedPasswordValidator.new(transport: transport)
        #   check.call(Udibo::OAuth2::Secret.new("example"))
        def call(password)
          raise ArgumentError, "expected a Secret" unless password.is_a?(Secret)

          hash = OpenSSL::Digest::SHA1.hexdigest(password.expose.encode(Encoding::UTF_8)).upcase
          request = Request.new(method: "GET", url: "#{@base}/#{hash[0, 5]}", headers: [%w[add-padding true]])
          begin
            response = @transport.call(request, timeout: @timeout, max_bytes: @limit)
            raise TransportError unless response.status.between?(200, 299) && response.body.bytesize <= @limit

            suffix = hash[5..]
            raise TransportError if response.body.empty?

            response.body.each_line do |line|
              candidate, _, count = line.strip.partition(":")
              raise TransportError unless /\A[A-F0-9]{35}\z/.match?(candidate) && /\A[0-9]+\z/.match?(count)

              if candidate == suffix && count.to_i >= @threshold
                return "This password has appeared in a data breach; choose a different one."
              end
            end
            nil
          rescue StandardError
            emit("password_policy.check_unavailable", validator: "breached_password", failed_open: @fail_open)
            "The password couldn't be checked against known breaches; try again." unless @fail_open
          end
        end
      end
    end
  end
end
