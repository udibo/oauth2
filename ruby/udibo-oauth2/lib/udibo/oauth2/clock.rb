# frozen_string_literal: true

module Udibo
  module OAuth2
    # Default clock. An application clock supplies now and monotonic_seconds.
    class Clock
      # Return a UTC timestamp for a protocol or storage operation.
      # @example
      #   Udibo::OAuth2::Clock.new.now.utc?
      def now
        Time.at(0, Process.clock_gettime(Process::CLOCK_REALTIME, :nanosecond), :nanosecond).utc
      end

      # Return seconds for measuring elapsed time within a process.
      # @example
      #   Udibo::OAuth2::Clock.new.monotonic_seconds
      def monotonic_seconds
        Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end
    end
  end
end
