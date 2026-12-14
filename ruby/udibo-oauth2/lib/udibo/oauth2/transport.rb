# frozen_string_literal: true

require "net/http"
require "socket"

module Udibo
  module OAuth2
    # A local network, capacity or endpoint failure.
    class TransportError < StandardError
    end

    # The requested host resolved to a destination outside the network policy.
    class PrivateNetworkRefusedError < TransportError
    end

    # A connection or the complete request outlived its deadline.
    class TransportTimeout < TransportError
    end

    # The server response exceeded its configured byte budget.
    class ResponseTooLarge < TransportError
    end

    # Synchronous, thread-safe HTTP transport. Resolve once per call and dial a
    # checked IP address while retaining the configured hostname for TLS.
    class NetHttpTransport
      FRAMING = %w[host connection keep-alive proxy-connection transfer-encoding te trailer
                   upgrade content-length accept-encoding].freeze
      private_constant :FRAMING

      # Keep private networks disabled except for a trusted internal deployment.
      # The concurrency cap bounds the number of deadline-controlled workers.
      # @example
      #   Udibo::OAuth2::NetHttpTransport.new(max_concurrency: 32)
      def initialize(allow_private_network: false, max_concurrency: 64)
        raise ArgumentError, "invalid request concurrency" unless max_concurrency.is_a?(Integer) && max_concurrency.positive?
        raise ArgumentError, "invalid network policy" unless [true, false].include?(allow_private_network)

        @allow_private = allow_private_network
        @slots = SizedQueue.new(max_concurrency)
      end

      # Send once, without retries, proxy discovery or redirects. Timeout is in seconds.
      # @example
      #   client = Udibo::OAuth2::NetHttpTransport.new
      #   request = Udibo::OAuth2::Request.new(method: "GET", url: "http://127.0.0.1/")
      #   begin
      #     client.call(request)
      #   rescue Udibo::OAuth2::TransportError
      #     # Private addresses are refused before connecting.
      #   end
      def call(request, timeout: 10, max_bytes: 65_536)
        unless timeout.is_a?(Numeric) && timeout.finite? && timeout.positive? &&
               max_bytes.is_a?(Integer) && max_bytes.positive?
          raise ArgumentError, "invalid HTTP limits"
        end

        begin
          @slots.push(true, true)
        rescue ThreadError
          raise TransportError, "transport capacity reached", cause: nil
        end
        begin
          worker = Thread.new do
            Thread.current.report_on_exception = false
            exchange(request, timeout, max_bytes)
          end
          raise TransportTimeout, "request deadline exceeded" unless worker.join(timeout)

          worker.value
        ensure
          begin
            worker.kill.join if worker&.alive?
          ensure
            @slots.pop
          end
        end
      end

      private

      def resolve(host)
        literal = NetworkAddress.literal(host)
        addresses = if literal
                      [literal]
                    else
                      Addrinfo.getaddrinfo(host, nil, nil, :STREAM).map { |info| IPAddr.new(info.ip_address) }
                    end
        if addresses.empty? || (!@allow_private && !addresses.all? { |ip| NetworkAddress.public?(ip) })
          raise PrivateNetworkRefusedError, "address refused"
        end

        addresses.fetch(0).to_s
      end

      def exchange(request, timeout, limit)
        uri = URI.parse(request.url)
        raise TransportError, "invalid endpoint" unless uri.is_a?(URI::HTTP) && !uri.fragment && !uri.userinfo

        host = uri.hostname.to_s
        address = resolve(host)
        http = Net::HTTP.new(host, uri.port, nil)
        http.ipaddr = address
        http.use_ssl = uri.scheme == "https"
        http.max_retries = 0
        http.open_timeout = http.read_timeout = http.write_timeout = timeout
        has_body = !request.body.empty? || %w[POST PUT PATCH].include?(request.method)
        wire = Net::HTTPGenericRequest.new(request.method, has_body, request.method != "HEAD", uri.request_uri,
                                           { "Accept-Encoding" => "identity" })
        %w[accept user-agent].each { |name| wire.delete(name) if request.header(name) }
        request.headers.each { |name, value| wire.add_field(name, value) unless FRAMING.include?(name) }
        wire.body = request.body if has_body
        http.start do |connection|
          connection.request(wire) { |reply| return read_response(reply, limit) }
        end
        raise TransportError, "missing HTTP response"
      rescue Net::OpenTimeout, Net::ReadTimeout, Net::WriteTimeout
        raise TransportTimeout, "request timed out", cause: nil
      rescue TransportError
        raise
      rescue StandardError
        raise TransportError, "HTTP request failed", cause: nil
      end

      def read_response(reply, limit)
        # @type var fields: headers
        fields = []
        reply.to_hash.each do |name, values|
          values.each { |value| fields << [name, value] }
        end
        body = +"".b
        reply.read_body do |chunk|
          raise ResponseTooLarge, "response too large" if chunk.bytesize > limit - body.bytesize

          body << chunk.b
        end
        Response.new(status: reply.code.to_i, headers: fields, body: body)
      end
    end
  end
end
