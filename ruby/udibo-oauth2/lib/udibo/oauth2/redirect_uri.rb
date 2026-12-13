# frozen_string_literal: true

require "simpleidn"
require "uri"

module Udibo
  module OAuth2
    # The shared ICANN and private suffix snapshot, loaded only on first use.
    module PublicSuffix
      LOCK = Mutex.new
      private_constant :LOCK

      # Snapshot provenance and rule count.
      # @example
      #   Udibo::OAuth2::PublicSuffix.info.fetch("retrieved")
      def self.info
        snapshot.fetch("info")
      end

      # Return true for invalid domains and public suffixes, including private hosting rules.
      # @example
      #   Udibo::OAuth2::PublicSuffix.public_suffix?("co.uk")
      def self.public_suffix?(domain)
        ascii = SimpleIDN.to_ascii(domain.delete_suffix(".")).downcase
        labels = ascii.split(".", -1)
        return true if labels.size < 2 || labels.any?(&:empty?) || !/\A[a-z0-9.-]+\z/.match?(ascii)

        rules = snapshot.fetch("rules")
        return false if rules.key?("!#{ascii}")

        rules.key?(ascii) || rules.key?("*.#{labels.drop(1).join('.')}")
      rescue RangeError, ArgumentError, EncodingError
        true
      end

      def self.snapshot
        LOCK.synchronize do
          @snapshot ||= begin
            data = JSON.parse(File.read(File.join(__dir__.to_s, "public_suffix.json")), freeze: true)
            data.merge("rules" => data.fetch("rules").to_h { |rule| [rule, true] }.freeze).freeze
          end
        end
      end
      private_class_method :snapshot
    end

    # Exact redirects, native loopback exceptions and opt-in wildcard host matching.
    module RedirectUri
      LOOPBACK = %r{\A(https?)://(127\.0\.0\.1|\[::1\])(?::([1-9][0-9]{0,4}))?([/?#].*)?\z}
      private_constant :LOOPBACK

      # Whether a registration contains a wildcard.
      # @example
      #   Udibo::OAuth2::RedirectUri.pattern?("https://*.example.com/cb")
      def self.pattern?(value)
        value.include?("*")
      end

      # Return the violated registration rule, or nil when acceptable.
      # @example
      #   Udibo::OAuth2::RedirectUri.check_pattern("https://*.example.com/cb",
      #                                           public_suffix: Udibo::OAuth2::PublicSuffix.method(:public_suffix?))
      def self.check_pattern(value, public_suffix: nil)
        return unless pattern?(value)

        uri = parse(value)
        return :syntax unless uri
        return :scheme unless uri.scheme == "https"
        return :wildcard_count unless value.count("*") == 1

        labels = uri.hostname.to_s.delete_suffix(".").split(".", -1)
        first = labels.fetch(0, "")
        return :wildcard_placement unless first.include?("*")
        return :syntax if first.downcase.start_with?("xn--") || labels.any?(&:empty?)

        parent = labels.drop(1).join(".").downcase
        return :parent_domain unless public_suffix && !public_suffix.call(parent) &&
                                     !public_suffix.call("udibo-public-suffix-probe.#{parent}")

        nil
      end

      # Return the authorizing registration. An absent suffix checker disables wildcard matches.
      # @example
      #   Udibo::OAuth2::RedirectUri.match(["http://127.0.0.1/cb"], "http://127.0.0.1:5000/cb")
      def self.match(registered, requested, public_suffix: nil)
        return if pattern?(requested)
        return requested if registered.include?(requested)

        loopback = LOOPBACK.match(requested)
        if loopback && loopback[3].to_s.to_i <= 65_535
          entry = registered.find do |candidate|
            rule = LOOPBACK.match(candidate)
            rule && rule[3].to_s.to_i <= 65_535 && rule[1] == loopback[1] && rule[2] == loopback[2] && rule[4] == loopback[4]
          end
          return entry if entry
        end
        registered.find do |candidate|
          pattern?(candidate) && !check_pattern(candidate, public_suffix: public_suffix) && matches?(candidate, requested)
        end
      end

      def self.parse(value)
        return unless value.ascii_only? && !/[\x00-\x20\x7f\\]/.match?(value)

        uri = URI.parse(value)
        uri if uri.hostname && uri.absolute?
      rescue URI::InvalidURIError
        nil
      end

      def self.matches?(candidate, requested)
        rule = parse(candidate)
        uri = parse(requested)
        return false unless rule && uri && uri.scheme == "https" && rule.port == uri.port
        return false unless rule.userinfo == uri.userinfo && rule.path == uri.path &&
                            rule.query == uri.query && rule.fragment == uri.fragment

        expected = rule.hostname.to_s.downcase.delete_suffix(".").split(".", -1)
        actual = uri.hostname.to_s.downcase.split(".", -1)
        return false unless actual.size == expected.size && actual.drop(1) == expected.drop(1)
        return false unless actual.all? { |label| valid_label?(label) }

        prefix, _, suffix = expected.fetch(0).partition("*")
        label = actual.fetch(0)
        label.size > prefix.size + suffix.size && label.start_with?(prefix) && label.end_with?(suffix)
      end

      def self.valid_label?(label)
        return false unless /\A[a-z0-9-]{1,63}\z/.match?(label)
        return true unless label.start_with?("xn--")

        decoded = SimpleIDN.to_unicode(label)
        !decoded.ascii_only? && !/[\p{C}\p{Z}]/.match?(decoded) && !/\A\p{M}/.match?(decoded) &&
          SimpleIDN.to_ascii(decoded) == label
      rescue RangeError, ArgumentError, EncodingError
        false
      end
      private_class_method :parse, :matches?, :valid_label?
    end
  end
end
