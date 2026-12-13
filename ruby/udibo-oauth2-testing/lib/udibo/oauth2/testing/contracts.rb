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

        # Supply a store with public "public" and confidential "private" (secret "pass", owner "owner").
        # The block creates a fresh fixture for each case.
        # @example
        #   Udibo::OAuth2::Testing::Contracts.client_service { Udibo::OAuth2::Testing::MemoryClientService.new }
        def self.client_service(&)
          checks = {
            "[contract:client-service/get/returns-undefined-unknown-id]" =>
              ->(store) { store.get("unknown").nil? },
            "[contract:client-service/get/returns-registered-client]" =>
              ->(store) { store.get("public")&.id == "public" },
            "[contract:client-service/getauthenticated/returns-public-client-without-secret]" =>
              ->(store) { store.get_authenticated("public")&.id == "public" },
            "[contract:client-service/getauthenticated/returns-undefined-public-client-presents]" =>
              ->(store) { store.get_authenticated("public", "extra").nil? },
            "[contract:client-service/getauthenticated/returns-public-client-presented-secret]" =>
              ->(store) { store.get_authenticated("public", "")&.id == "public" },
            "[contract:client-service/getauthenticated/returns-undefined-confidential-client-no]" =>
              ->(store) { store.get_authenticated("private").nil? },
            "[contract:client-service/getauthenticated/returns-undefined-confidential-client-wrong]" =>
              ->(store) { store.get_authenticated("private", "wrong").nil? },
            "[contract:client-service/getauthenticated/returns-undefined-placeholder-secret]" =>
              ->(store) { store.get_authenticated("private", "[REDACTED]").nil? },
            "[contract:client-service/getauthenticated/returns-confidential-client-matching-secret]" =>
              ->(store) { store.get_authenticated("private", "pass")&.id == "private" },
            "[contract:client-service/getuser/resolves-nothing-client-registered-without]" =>
              ->(store) { store.get_user(store.get("public") || raise).nil? },
            "[contract:client-service/getuser/returns-associated-user-was-registered]" =>
              ->(store) { store.get_user(store.get("private") || raise)&.id == "owner" }
          }
          checks.to_h do |tag, check|
            id = tag.delete_prefix("[contract:").delete_suffix("]")
            [id, lambda do
              raise "Failed #{id}" unless check.call(yield)

              true
            end]
          end
        end

        # Supply a store containing user "owner" with username "login" and password "pass".
        # The block creates a fresh fixture for each case.
        # @example
        #   Udibo::OAuth2::Testing::Contracts.user_service { Udibo::OAuth2::Testing::MemoryUserService.new }
        def self.user_service(&)
          checks = {
            "[contract:user-service/get/returns-undefined-unknown-id]" =>
              ->(store) { store.get("unknown").nil? },
            "[contract:user-service/get/returns-user-known-id]" =>
              ->(store) { store.get("owner")&.id == "owner" },
            "[contract:user-service/getauthenticated/returns-undefined-unknown-username]" =>
              ->(store) { store.get_authenticated("unknown", "pass").nil? },
            "[contract:user-service/getauthenticated/returns-undefined-wrong-password]" =>
              ->(store) { store.get_authenticated("login", "wrong").nil? },
            "[contract:user-service/getauthenticated/returns-user-username-password-match]" =>
              ->(store) { store.get_authenticated("login", "pass")&.id == "owner" }
          }
          checks.to_h do |tag, check|
            id = tag.delete_prefix("[contract:").delete_suffix("]")
            [id, lambda do
              raise "Failed #{id}" unless check.call(yield)

              true
            end]
          end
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
