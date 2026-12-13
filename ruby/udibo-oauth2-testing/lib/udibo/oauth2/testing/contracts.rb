# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # Contract cases are callable objects indexed by their shared IDs.
      # Pass a fresh fixture factory to each suite.
      module Contracts
        # Register one test method per case in a Minitest::Test subclass.
        # @example
        #   suite = Udibo::OAuth2::Testing::Contracts
        #   cases = suite.discovery_cache { Udibo::OAuth2::MemoryDiscoveryCache.new }
        #   suite.minitest(Class.new, cases)
        def self.minitest(test_class, cases)
          cases.each do |name, run|
            test_class.define_method("test_[contract:#{name}]") do
              # @type self: Udibo::OAuth2::Testing::Contracts::_Test
              assert run.call
            end
          end
        end

        # Register the same cases with an RSpec example group.
        # @example
        #   require "rspec/core"
        #   suite = Udibo::OAuth2::Testing::Contracts
        #   cases = suite.discovery_cache { Udibo::OAuth2::MemoryDiscoveryCache.new }
        #   RSpec.describe("Discovery") { suite.rspec(self, cases) }
        def self.rspec(group, cases)
          cases.each { |name, run| group.it("[contract:#{name}]") { run.call } }
        end

        # Check a cache that coalesces concurrent loads for the same issuer.
        # @example
        #   Udibo::OAuth2::Testing::Contracts.discovery_cache { Udibo::OAuth2::MemoryDiscoveryCache.new }
        def self.discovery_cache(&factory)
          Discovery.cases(factory)
        end
      end
    end
  end
end

require_relative "discovery_contract"
