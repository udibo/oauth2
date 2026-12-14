# frozen_string_literal: true

module Udibo
  # Redacted HTTP access logs.
  module OAuth2
    # Retain the URL path and each query name in order, without query values,
    # authority or fragment. Do not put credentials in paths or field names.
    # @example
    #   Udibo::OAuth2.redacted_request_target("https://app.example/cb?code=demo&state=example")
    def self.redacted_request_target(url)
      uri = URI.parse(url)
      raise ArgumentError, "expected an absolute HTTP URL" unless uri.is_a?(URI::HTTP) && uri.host

      path = uri.path.to_s
      path = "/" if path.empty?
      names = uri.query.to_s.split("&").reject(&:empty?).map do |field|
        name = URI.decode_www_form_component(field.partition("=").first)
        escaped = name.b.gsub(/[^a-zA-Z0-9!'()*._~-]/n) { |byte| format("%%%02X", byte.ord) }
        "#{escaped}=[redacted]"
      end
      names.empty? ? path : "#{path}?#{names.join('&')}"
    rescue URI::Error, ArgumentError
      raise ArgumentError, "invalid request target", cause: nil
    end

    module Rack
      # Request summaries for a Rack stack. Mount outside the OAuth endpoints
      # and disable access logs that record the unfiltered request target.
      class RequestLogger
        # Supply a standard Logger or a compatible object that accepts info.
        # @example
        #   require "logger"
        #   app = ->(_env) { [204, {}, []] }
        #   Udibo::OAuth2::Rack::RequestLogger.new(app, logger: Logger.new(nil))
        def initialize(app, logger:, clock: Clock.new)
          @app = app
          @logger = logger
          @clock = clock
          @context = Object.new
        end

        # Pass through the original Rack response, including its streaming body.
        # @example
        #   require "logger"
        #   app = ->(_env) { [204, {}, []] }
        #   logged = Udibo::OAuth2::Rack::RequestLogger.new(app, logger: Logger.new(nil))
        #   logged.call("REQUEST_METHOD" => "GET", "PATH_INFO" => "/cb", "QUERY_STRING" => "code=demo")
        def call(env)
          groups = Thread.current[:udibo_oauth2_requests] ||= {}
          nested = groups.key?(@context)
          empty = [] # : Array[String]
          calls = groups[@context] ||= empty

          started = timestamp
          summary = describe_request(env)
          status = 500
          begin
            response = @app.call(env)
            status = response.first if response.is_a?(Array)
            response
          ensure
            unless nested
              groups.delete(@context)
              Thread.current[:udibo_oauth2_requests] = nil if groups.empty?
            end
            record(summary, status, started, calls, nested)
          end
        end

        private

        def describe_request(env)
          method = env["REQUEST_METHOD"]
          method = "[invalid method]" unless method.is_a?(String) && /\A[A-Za-z0-9_-]+\z/.match?(method)
          path = env["SCRIPT_NAME"].to_s + env.fetch("PATH_INFO")
          raise ArgumentError unless path.start_with?("/") && !path.match?(/[?#]/)

          target = OAuth2.redacted_request_target("https://app.invalid#{path}?#{env['QUERY_STRING']}")
          "#{method} #{target}"
        rescue StandardError
          "[unreadable target]"
        end

        def timestamp
          @clock.monotonic_seconds
        rescue StandardError
          nil
        end

        def record(summary, status, started, calls, nested)
          status = 500 unless status.is_a?(Integer) && status.between?(100, 599)
          finished = timestamp
          elapsed = started && finished ? ((finished - started) * 1000).round : 0
          line = "#{summary} #{status} #{elapsed}ms"
          if nested
            calls << line
          else
            suffix = calls.empty? ? "" : " [#{calls.join(', ')}]"
            @logger.info("--> #{line}#{suffix}")
          end
        rescue StandardError
          # A logging failure must not replace the response or original exception.
          nil
        end
      end
    end
  end
end
