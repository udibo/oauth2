# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      module Contracts
        # @api private
        class Discovery
          ISSUER = "https://contract.example"
          DOCUMENT = { "issuer" => ISSUER, "token_endpoint" => "#{ISSUER}/token" }.freeze
          CASES = {
            "[contract:discovery-cache/serves-fresh-entry-without-loading]" => :fresh,
            "[contract:discovery-cache/does-not-keep-failed-load]" => :retry_load,
            "[contract:discovery-cache/gives-overlapping-caller-loads-metadata]" => :overlap,
            "[contract:discovery-cache/gives-overlapping-caller-failed-loads]" => :failed,
            "[contract:discovery-cache/cancelling-follower-preserves-load]" => :cancel
          }.freeze

          def self.cases(factory)
            CASES.to_h do |tag, scenario|
              [tag.delete_prefix("[contract:").delete_suffix("]"), -> { new(factory.call).run(scenario) }]
            end
          end

          def initialize(cache)
            @cache = cache
            @calls = Queue.new
            @started = Queue.new
            @release = Queue.new
          end

          def run(scenario)
            if scenario == :fresh
              2.times { check!(resolve == DOCUMENT) }
            elsif scenario == :retry_load
              check!(resolve(fail_load: true) == :failed)
              check!(resolve == DOCUMENT)
            else
              overlap(scenario)
            end
            expected = %i[retry_load failed].include?(scenario) ? 2 : 1
            check!(@calls.size == expected)
          end

          private

          def check!(condition)
            raise "discovery cache contract failed" unless condition

            condition
          end

          def resolve(fail_load: false, hold: false)
            @cache.resolve(ISSUER) do
              @calls << true
              if hold
                @started << true
                check!(@release.pop(timeout: 5))
              end
              raise IOError, "issuer unreachable" if fail_load

              DOCUMENT
            end.metadata
          rescue IOError => e
            check!(e.message == "issuer unreachable")
            :failed
          end

          def overlap(scenario)
            failed = scenario == :failed
            first = Thread.new { resolve(hold: true, fail_load: failed) }
            check!(@started.pop(timeout: 5))
            follower = Thread.new { resolve }
            clock = Clock.new
            deadline = clock.monotonic_seconds + 5
            Thread.pass while follower.status == "run" && clock.monotonic_seconds < deadline
            check!(follower.status == "sleep")
            if scenario == :cancel
              follower.kill
              follower.join
            end
            @release << true
            expected = failed ? :failed : DOCUMENT
            check!(first.join(5) && first.value == expected)
            check!(follower.join(5) && follower.value == expected) unless scenario == :cancel
            check!(resolve == DOCUMENT)
          ensure
            @release.close
            [first, follower].compact.each { |thread| thread.kill.join if thread.alive? }
          end
        end
        private_constant :Discovery
      end
    end
  end
end
