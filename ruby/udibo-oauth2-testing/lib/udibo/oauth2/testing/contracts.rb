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
          checked_cases(checks, &)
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
          checked_cases(checks, &)
        end

        # Check a fresh code store with the supplied registered client and user.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   model = Data.define(:id)
        #   client = clients.add(model.new("app"))
        #   user = users.add(model.new("me"))
        #   kit::Contracts.authorization_code_service(client: client, user: user) do
        #     kit::MemoryAuthorizationCodeService.new(clients: clients, users: users)
        #   end
        def self.authorization_code_service(client:, user:, clock: Clock.new, supports_dpop_jkt: false)
          scenarios = {
            "[contract:authorization-code-service/generatecode-returns-unique-strings]" => :unique,
            "[contract:authorization-code-service/expiresat-returns-future-date]" => :lifetime,
            "[contract:authorization-code-service/save-get-round-trips-authorization]" => :bindings,
            "[contract:authorization-code-service/preserves-exact-resource-through-save]" => :resource,
            "[contract:authorization-code-service/preserves-actor-through-save]" => :actor,
            "[contract:authorization-code-service/get-returns-undefined-unknown-code]" => :unknown,
            "[contract:authorization-code-service/get-finds-nothing-by-placeholder-code]" => :placeholder,
            "[contract:authorization-code-service/revoke-deletes-code-string]" => :revoke,
            "[contract:authorization-code-service/revoke-returns-false-unknown-code]" => :missing,
            "[contract:authorization-code-service/revoke-answers-false-code-already]" => :repeated,
            "[contract:authorization-code-service/revoke-claims-saved-code-exactly]" => :race
          }
          if supports_dpop_jkt
            scenarios["[contract:authorization-code-service/preserves-dpop-jkt-through-save]"] = :thumbprint
          end
          scenarios.to_h do |tag, scenario|
            id = tag.delete_prefix("[contract:").delete_suffix("]")
            [id, lambda do
              store = yield
              code = store.generate_code(client: client, user: user)
              expires_at = store.expires_at(client: client, user: user)
              actor = { "sub" => "support", "act" => { "sub" => "agent" } }
              thumbprint = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
              resource = "https://api.example/A%2Fb/"
              record = AuthorizationCode.new(code: code, expires_at: expires_at, client: client, user: user,
                                             redirect_uri: "https://app.example/cb", challenge: "abc",
                                             challenge_method: "S256", nonce: "nonce-1",
                                             dpop_jkt: scenario == :thumbprint ? thumbprint : nil,
                                             actor: scenario == :actor ? actor : nil,
                                             resource: scenario == :resource ? resource : nil)
              saved = store.save(record)
              raw = code.expose
              ok = case scenario
                   when :unique
                     !code.matches?(store.generate_code(client: client, user: user).expose)
                   when :lifetime then expires_at > clock.now
                   when :bindings
                     found = store.get(raw)
                     found&.code&.matches?(raw) && found.client.id == client.id && found.user.id == user.id &&
                     found.redirect_uri == record.redirect_uri && found.challenge == record.challenge &&
                     found.challenge_method == record.challenge_method && found.nonce == record.nonce &&
                     found.expires_at == expires_at
                   when :resource then saved.resource == resource && store.get(raw)&.resource == resource
                   when :thumbprint then saved.dpop_jkt == thumbprint && store.get(raw)&.dpop_jkt == thumbprint
                   when :actor then saved.actor == actor && store.get(raw)&.actor == actor
                   when :unknown then store.get("unknown").nil?
                   when :placeholder then store.get("[REDACTED]").nil?
                   when :revoke then store.revoke(raw) && store.get(raw).nil?
                   when :missing then store.revoke("unknown") == false
                   when :repeated then store.revoke(raw) && store.revoke(raw) == false
                   when :race then race { store.revoke(raw) }.count(true) == 1 && store.get(raw).nil?
                   end
              raise "Failed #{id}" unless ok

              true
            end]
          end
        end

        def self.race(count: 8, &)
          ready = Queue.new
          start = Queue.new
          workers = Array.new(count) do |caller_id|
            Thread.new do
              ready << true
              start.pop
              yield caller_id
            end
          end
          workers.size.times { ready.pop }
          start.close
          workers.map(&:value)
        ensure
          start&.close
          workers&.each(&:join)
        end
        private_class_method :race

        # Check atomic proof consumption against a fresh store per case.
        # @example
        #   Udibo::OAuth2::Testing::Contracts.dpop_replay_store { Udibo::OAuth2::MemoryDpopReplayStore.new }
        def self.dpop_replay_store(clock: Clock.new, &)
          checks = {
            "[contract:dpop-replay-store/spends-key-once]" => lambda do |store|
              store.spend("jkt:jti-1", expires_at: clock.now + 60) &&
                store.spend("jkt:jti-1", expires_at: clock.now + 60) == false
            end,
            "[contract:dpop-replay-store/spends-distinct-keys-independently]" => lambda do |store|
              %w[jkt:jti-1 jkt:jti-2 other:jti-1].all? { |key| store.spend(key, expires_at: clock.now + 60) }
            end,
            "[contract:dpop-replay-store/lets-exactly-concurrent-spends-key]" => lambda do |store|
              race(count: 16) { store.spend("jkt:race", expires_at: clock.now + 60) }.count(true) == 1
            end,
            "[contract:dpop-replay-store/spends-key-again-once-record]" => lambda do |store|
              store.spend("jkt:expired", expires_at: clock.now - 1) &&
                store.spend("jkt:expired", expires_at: clock.now + 60)
            end
          }
          checked_cases(checks, &)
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
