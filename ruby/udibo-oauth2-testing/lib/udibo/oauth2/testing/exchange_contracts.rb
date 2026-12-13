# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # Atomic code and device-code exchange contracts.
      module Contracts
        # Check code-exchange. Yield a fresh token store, code store and device store sharing the given clock.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   clients = kit::MemoryClientService.new
        #   users = kit::MemoryUserService.new
        #   model = Data.define(:id)
        #   app = clients.add(model.new("app"))
        #   user = users.add(model.new("owner"))
        #   kit::Contracts.code_exchange(client: app, user: user) do |clock|
        #     options = { clients: clients, users: users, clock: clock }
        #     codes = kit::MemoryAuthorizationCodeService.new(**options)
        #     devices = kit::MemoryDeviceAuthorizationService.new(**options)
        #     [kit::MemoryTokenStore.new(**options, codes: codes, devices: devices), codes, devices]
        #   end
        def self.code_exchange(client:, user:)
          Exchanges::CODE_EXCHANGE.to_h do |tag, scenario|
            id = tag.delete_prefix("[contract:").delete_suffix("]")
            [id, lambda do
              clock = ManualClock.new(now: Time.at(1_700_000_000))
              fixture = Exchanges.new(yield(clock), client, user, clock)
              raise "Failed #{id}" unless fixture.run(scenario, device: false)

              true
            end]
          end
        end

        # Check device-code-exchange. Yield a fresh token store, code store and device store sharing the given clock.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   clients = kit::MemoryClientService.new
        #   users = kit::MemoryUserService.new
        #   model = Data.define(:id)
        #   app = clients.add(model.new("app"))
        #   user = users.add(model.new("owner"))
        #   kit::Contracts.device_code_exchange(client: app, user: user) do |clock|
        #     options = { clients: clients, users: users, clock: clock }
        #     codes = kit::MemoryAuthorizationCodeService.new(**options)
        #     devices = kit::MemoryDeviceAuthorizationService.new(**options)
        #     [kit::MemoryTokenStore.new(**options, codes: codes, devices: devices), codes, devices]
        #   end
        def self.device_code_exchange(client:, user:)
          Exchanges::DEVICE_CODE_EXCHANGE.to_h do |tag, scenario|
            id = tag.delete_prefix("[contract:").delete_suffix("]")
            [id, lambda do
              clock = ManualClock.new(now: Time.at(1_700_000_000))
              fixture = Exchanges.new(yield(clock), client, user, clock)
              raise "Failed #{id}" unless fixture.run(scenario, device: true)

              true
            end]
          end
        end

        # Fresh code-exchange fixtures.
        class Exchanges
          CODE_EXCHANGE = {
            "[contract:code-exchange/claims-code-saves-token-call]" => :claim,
            "[contract:code-exchange/keeps-codes-resource-token-saves]" => :resource,
            "[contract:code-exchange/revokes-token-saved-codeverifierhash-was]" => :verifier,
            "[contract:code-exchange/keeps-tokens-codeverifierhash-so-revokecode]" => :wrong_verifier,
            "[contract:code-exchange/refuses-code-was-already-claimed]" => :claimed,
            "[contract:code-exchange/keys-claim-saved-token-presented]" => :presented,
            "[contract:code-exchange/gives-concurrent-exchanges-code-exactly]" => :race
          }.freeze
          DEVICE_CODE_EXCHANGE = {
            "[contract:device-code-exchange/claims-authorization-both-codes-saves]" => :claim,
            "[contract:device-code-exchange/refuses-authorization-was-already-claimed]" => :claimed,
            "[contract:device-code-exchange/keys-claim-presented-device-code]" => :presented,
            "[contract:device-code-exchange/persists-exactly-token-n-concurrent]" => :race
          }.freeze

          def initialize(services, client, user, clock)
            @store, @codes, @devices = services
            @client = client
            @user = user
            @clock = clock
            @resource = "https://api.example/A%2Fb/"
          end

          def run(scenario, device:)
            record = save("presented", device)
            record = save("different", device) if scenario == :presented
            if scenario == :race
              results = Contracts.send(:race) { |i| exchange(record, i).outcome }
              return results.count(:exchanged) == 1 && results.count(:claimed) == 7 && gone?(device) &&
                     results.each_with_index.all? do |outcome, index|
                       @store.get_token("token-#{index}").nil? == (outcome == :claimed)
                     end
            end

            result = exchange(record, 0)
            unless result.outcome == :exchanged && result.token&.access_token&.matches?("token-0") && gone?(device)
              return false
            end

            stored = @store.get_token("token-0")
            return false unless stored&.access_token&.matches?("token-0")

            case scenario
            when :claim
              device || (@store.revoke_code("presented") && @store.get_token("token-0").nil?)
            when :resource then stored.resource == @resource
            when :verifier
              @store.revoke_code("presented", code_verifier_hash: "digest") && @store.get_token("token-0").nil?
            when :wrong_verifier
              !@store.revoke_code("presented", code_verifier_hash: "wrong") && @store.get_token("token-0") &&
                @store.revoke_code("presented", code_verifier_hash: "digest") && @store.get_token("token-0").nil?
            when :claimed
              exchange(record, 1).outcome == :claimed && @store.get_token("token-1").nil?
            when :presented
              return @devices.get_by_device_code("different") if device

              @codes.get("different") && !@store.revoke_code("different") && @store.revoke_code("presented") &&
                @store.get_token("token-0").nil?
            end
          end

          private

          def save(value, device)
            deadline = @clock.now + 60
            if device
              @devices.save(DeviceAuthorization.new(device_code: Secret.new(value), user_code: Secret.new("u-#{value}"),
                                                    client: @client, expires_at: deadline))
              @devices.approve(device_code: value, user: @user)
            else
              @codes.save(AuthorizationCode.new(code: Secret.new(value), client: @client, user: @user, expires_at: deadline,
                                                resource: @resource))
            end
          end

          def exchange(record, index)
            token = Token.new(access_token: Secret.new("token-#{index}"), client: @client, user: @user,
                              access_token_expires_at: @clock.now + 60, resource: @resource, code_verifier_hash: "digest")
            if record.is_a?(DeviceAuthorization)
              @store.exchange_device_code("presented", authorization: record, token: token)
            else
              @store.exchange_code("presented", authorization: record, token: token)
            end
          end

          def gone?(device)
            return @codes.get("presented").nil? unless device

            @devices.get_by_device_code("presented").nil? && @devices.get_by_user_code("u-presented").nil?
          end
        end
        private_constant :Exchanges
      end
    end
  end
end
