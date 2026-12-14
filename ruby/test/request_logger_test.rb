# frozen_string_literal: true

require_relative "test_helper"
require "logger"
require "stringio"

class RequestLoggerTest < Minitest::Test
  Middleware = Udibo::OAuth2::Rack::RequestLogger

  def setup
    @io = StringIO.new
    @logger = Logger.new(@io)
    @logger.formatter = ->(_, _, _, line) { "#{line}\n" }
    @env = { "REQUEST_METHOD" => "GET", "PATH_INFO" => "/cb", "HTTP_AUTHORIZATION" => "private",
             "QUERY_STRING" => "code=hidden&code=another&na+me=private&%0A=user" }
  end

  def test_nested_rack_calls_and_original_stream
    clock = Udibo::OAuth2::Testing::ManualClock.new(now: Time.at(0))
    response = [200, { "set-cookie" => ["a=private", "b=private"] }, Object.new]
    logged = nil
    app = lambda do |env|
      logged.call(env.merge("PATH_INFO" => "/internal", "QUERY_STRING" => "")) if env["PATH_INFO"] == "/cb"
      clock.advance(milliseconds: 5)
      response
    end
    logged = Middleware.new(app, logger: @logger, clock: clock)

    assert_same response, logged.call(@env)
    assert_equal "--> GET /cb?code=[redacted]&code=[redacted]&na%20me=[redacted]&%0A=[redacted] 200 10ms " \
                 "[GET /internal 200 5ms]\n", @io.string
  end

  def test_unsafe_rack_fields_and_errors
    app = ->(*) { raise IOError, "hidden" }
    logged = Middleware.new(app, logger: @logger)
    assert_raises(IOError) { logged.call(@env.merge("PATH_INFO" => "/cb?code=hidden")) }
    assert_raises(IOError) { logged.call(@env.merge("REQUEST_METHOD" => "GET\nhidden", "QUERY_STRING" => "")) }
    assert_raises(IOError) { logged.call(@env.merge("QUERY_STRING" => "%ZZ=hidden")) }
    refute_match(/hidden|private/, @io.string)
    assert_includes @io.string, "[unreadable target] 500"
    assert_includes @io.string, "[invalid method] /cb 500"
    assert_equal 3, @io.string.lines.size
  end

  def test_logging_and_clock_failure_cannot_replace_app_result
    broken = Object.new
    def broken.info(*)
      raise IOError
    end

    def broken.monotonic_seconds
      raise IOError
    end
    logged = Middleware.new(->(*) { [204, {}, []] }, logger: broken, clock: broken)

    assert_equal 204, logged.call(@env).first
  end
end
