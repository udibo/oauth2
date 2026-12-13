# frozen_string_literal: true

require "ipaddr"

module Udibo
  module OAuth2
    # RFC 8707 resource indicator syntax. Validation never changes the original spelling.
    module ResourceIndicator
      PART = /(?:[A-Za-z0-9._~!$&'()*+,;=-]|%[0-9A-Fa-f]{2})/
      AUTHORITY = /\A(?:(?:#{PART}|:)*@)?(\[[^\]]+\]|#{PART}*)(?::[0-9]*)?\z/
      private_constant :PART, :AUTHORITY

      # Check one absolute URI without a fragment, including non-HTTP schemes.
      # @example
      #   Udibo::OAuth2::ResourceIndicator.valid?("urn:example:resource")
      def self.valid?(value)
        return false unless value.is_a?(String) && value.ascii_only?

        match = /\A[A-Za-z][A-Za-z0-9+.-]*:([^?#]*)(?:\?([^#]*))?\z/.match(value)
        return false unless match

        path = match[1].to_s
        return false unless %r{\A(?:#{PART}|[:@/?])*\z}o.match?(match[2].to_s)

        if path.start_with?("//")
          authority, _, path = path.delete_prefix("//").partition("/")
          host = AUTHORITY.match(authority)&.[](1)
          return false unless host
          return false if host.start_with?("[") && !literal?(host.delete_prefix("[").delete_suffix("]"))
        end
        %r{\A(?:#{PART}|[:@/])*\z}o.match?(path)
      end

      # Read an opted-in single resource parameter. Equal repeats are also invalid.
      # @example
      #   Udibo::OAuth2::ResourceIndicator.read(["https://api.example/"])
      def self.read(values)
        return if values.empty?

        value = values.fetch(0)
        raise Error.new(code: "invalid_target", message: "invalid resource") unless values.length == 1 && valid?(value)

        value
      end

      def self.literal?(value)
        return true if /\A[vV][0-9A-Fa-f]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+\z/.match?(value)
        return false unless /\A[0-9a-fA-F:.]+\z/.match?(value)

        IPAddr.new(value).ipv6?
      rescue IPAddr::InvalidAddressError
        false
      end
      private_class_method :literal?
    end

    # Address policy applied to literal hosts and every DNS result before dialing.
    module NetworkAddress
      BLOCKED = %w[0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12
                   192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24
                   203.0.113.0/24 224.0.0.0/3 2001::/23 2001:db8::/32 2002::/16 3fff::/20].map do |s|
        IPAddr.new(s).freeze
      end.freeze
      GLOBAL = IPAddr.new("2000::/3").freeze
      NAT64 = IPAddr.new("64:ff9b::/96").freeze
      private_constant :BLOCKED, :GLOBAL, :NAT64

      # Parse an IPv6 literal or an IPv4 host in dotted, shortened, decimal, octal or hex notation.
      # @example
      #   Udibo::OAuth2::NetworkAddress.literal("127.1")
      def self.literal(host)
        return unless host.ascii_only?

        if host.include?(":")
          return unless /\A[0-9A-Fa-f:.]+\z/.match?(host)

          return IPAddr.new(host)
        end

        parts = host.delete_suffix(".").split(".", -1)
        return unless parts.length.between?(1, 4)

        numbers = parts.map do |part|
          return nil unless /\A(?:0[xX][0-9a-fA-F]{0,8}|0[0-7]{0,11}|[1-9][0-9]{0,9})\z/.match?(part)

          part.to_i(0)
        end
        last = numbers.pop || return
        return if numbers.any? { |n| n > 255 } || last >= (1 << (8 * (4 - numbers.size)))

        numbers.each_with_index { |n, i| last |= n << (24 - (8 * i)) }
        IPAddr.new_ntoh([last].pack("N"))
      rescue IPAddr::InvalidAddressError
        nil
      end

      # Admit global unicast addresses. Mapped and NAT64 literals inherit their IPv4 policy.
      # @example
      #   Udibo::OAuth2::NetworkAddress.public?(IPAddr.new("127.0.0.1"))
      def self.public?(address)
        if address.ipv6?
          if address.ipv4_mapped? || NAT64.include?(address)
            address = IPAddr.new_ntoh([address.to_i & 0xffff_ffff].pack("N"))
          elsif !GLOBAL.include?(address)
            return false
          end
        end
        BLOCKED.none? { |range| range.include?(address) }
      end
    end
  end
end
