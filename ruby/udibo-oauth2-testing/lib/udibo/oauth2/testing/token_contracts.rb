# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # Shared token policy and generator checks.
      module Contracts
        # Exercise scope decisions and deadlines with and without a user.
        # @example
        #   model = Data.define(:id)
        #   Udibo::OAuth2::Testing::Contracts.token_policy(client: model.new("app"), user: model.new("user")) do
        #     Udibo::OAuth2::TokenPolicy.new
        #   end
        def self.token_policy(client:, user:, scope: Scope.parse("read"), clock: Clock.new, &)
          checks = {
            "[contract:token-policy/grants-supported-scope-client-user]" => lambda do |policy|
              decision = policy.accepted_scope(client: client, user: user, scope: scope)
              decision == :accept || decision == scope
            end,
            "[contract:token-policy/accepts-scope-client-no-user]" => lambda do |policy|
              decision = policy.accepted_scope(client: client, user: nil, scope: scope)
              decision == :accept || decision.is_a?(Scope)
            end,
            "[contract:token-policy/dates-access-expiry-after-now]" => lambda do |policy|
              [user, nil].all? do |owner|
                before = clock.now
                expiry = policy.access_token_expires_at(client: client, user: owner, scope: scope)
                expiry.nil? || expiry > before
              end
            end,
            "[contract:token-policy/dates-refresh-expiry-after-now]" => lambda do |policy|
              before = clock.now
              expiry = policy.refresh_token_expires_at(client: client, user: user, scope: scope)
              expiry.nil? || expiry > before
            end,
            "[contract:token-policy/ends-family-after-anchor]" => lambda do |policy|
              anchor = clock.now
              expiry = policy.refresh_token_family_expires_at(client: client, user: user, scope: scope,
                                                              family_created_at: anchor)
              expiry.nil? || expiry > anchor
            end
          }
          checked_cases(checks, &)
        end

        # Check distinct credentials from a fresh generator for each test.
        # @example
        #   model = Data.define(:id)
        #   Udibo::OAuth2::Testing::Contracts.token_generator(client: model.new("app"), user: model.new("user")) do
        #     Udibo::OAuth2::TokenGenerator.new
        #   end
        def self.token_generator(client:, user:, scope: Scope.parse("read"), clock: Clock.new, &)
          checks = {
            "[contract:token-generator/produces-unique-access-tokens]" => lambda do |generator|
              deadline = clock.now + 3600
              first, second = Array.new(2) do
                generator.generate_access_token(client: client, user: user, scope: scope, expires_at: deadline)
              end
              distinct?(first, second)
            end,
            "[contract:token-generator/produces-unique-refresh-tokens]" => lambda do |generator|
              first, second = Array.new(2) { generator.generate_refresh_token(client: client, user: user, scope: scope) }
              distinct?(first, second)
            end,
            "[contract:token-generator/generates-access-token-client-no-user]" => lambda do |generator|
              token = generator.generate_access_token(client: client, user: nil, scope: scope, expires_at: clock.now + 3600)
              token.is_a?(Secret) && !token.expose.empty?
            end
          }
          checked_cases(checks, &)
        end

        def self.distinct?(first, second)
          first.is_a?(Secret) && second.is_a?(Secret) && !first.expose.empty? && !second.expose.empty? &&
            !first.matches?(second.expose)
        end
        private_class_method :distinct?

        def self.checked_cases(checks)
          checks.keys.to_h do |tag|
            check = checks.fetch(tag)
            id = tag.delete_prefix("[contract:").delete_suffix("]")
            [id, lambda do
              raise "Failed #{id}" unless check.call(yield)

              true
            end]
          end
        end
        private_class_method :checked_cases
      end
    end
  end
end
