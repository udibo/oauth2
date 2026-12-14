# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # Store conformance runners.
      module Contracts
        # Supply a new store with a registered client and two distinct registered users.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   model = Data.define(:id)
        #   app = clients.add(model.new("app"))
        #   a = users.add(model.new("one"))
        #   b = users.add(model.new("two"))
        #   kit::Contracts.device_authorization_service(client: app, user: a, other: b) do
        #     kit::MemoryDeviceAuthorizationService.new(clients: clients, users: users)
        #   end
        def self.device_authorization_service(client:, user:, other:, clock: Clock.new)
          raise ArgumentError, "expected different users" if user.id == other.id

          Devices::SCENARIOS.to_h do |tag, scenario|
            id = tag.delete_prefix("[contract:").delete_suffix("]")
            [id, lambda do
              raise "Failed #{id}" unless Devices.new(yield, client, user, other, clock).run(scenario)

              true
            end]
          end
        end

        # A fresh fixture for each store scenario.
        class Devices
          SCENARIOS = {
            "[contract:device-authorization-service/generatedevicecode-generateusercode-produce-unique-strings]" => :unique,
            "[contract:device-authorization-service/save-lookup-device-code]" => :device,
            "[contract:device-authorization-service/save-lookup-user-code]" => :code,
            "[contract:device-authorization-service/getbydevicecode-getbyusercode-return-undefined-unknown]" => :unknown,
            "[contract:device-authorization-service/getbydevicecode-getbyusercode-find-nothing-by-placeholder]" =>
              :placeholder,
            "[contract:device-authorization-service/approve-marks-authorization-approving-user]" => :approve,
            "[contract:device-authorization-service/deny-marks-authorization-denied]" => :deny,
            "[contract:device-authorization-service/updatelastpolled-records-poll-time]" => :poll,
            "[contract:device-authorization-service/revoke-answers-true-only-call]" => :revoke,
            "[contract:device-authorization-service/revoke-device-code-clears-both]" => :revoke_device,
            "[contract:device-authorization-service/revoke-user-code-clears-both]" => :revoke_user,
            "[contract:device-authorization-service/revoke-answers-true-once-across]" => :revoke_both,
            "[contract:device-authorization-service/revoke-answers-true-exactly-n]" => :race_revoke,
            "[contract:device-authorization-service/revoke-user-code-consumes-device-code]" => :revoke_approved,
            "[contract:device-authorization-service/approve-by-user-code]" => :approve_user,
            "[contract:device-authorization-service/approve-by-device-code]" => :approve_device,
            "[contract:device-authorization-service/deny-by-user-code]" => :deny_user,
            "[contract:device-authorization-service/approve-refuses-authorization-was-already]" => :approve_claimed,
            "[contract:device-authorization-service/deny-refuses-authorization-was-already]" => :deny_claimed,
            "[contract:device-authorization-service/approve-refuses-authorization-user-already]" => :approve_approved,
            "[contract:device-authorization-service/approve-refuses-denied-authorization-which]" => :approve_denied,
            "[contract:device-authorization-service/deny-refuses-approved-authorization-which]" => :deny_approved,
            "[contract:device-authorization-service/approve-refuses-expired-authorization]" => :approve_expired,
            "[contract:device-authorization-service/deny-refuses-expired-authorization]" => :deny_expired,
            "[contract:device-authorization-service/approve-takes-effect-exactly-n]" => :race_approve,
            "[contract:device-authorization-service/approve-racing-claim-never-restores]" => :mixed,
            "[contract:device-authorization-service/updatelastpolled-by-device-code]" => :interval
          }.freeze

          def initialize(store, client, user, other, clock)
            @store = store
            @client = client
            @user = user
            @other = other
            @clock = clock
          end

          def run(scenario)
            return compete(scenario) if %i[race_revoke race_approve].include?(scenario)
            return mixed if scenario == :mixed

            save(expired: %i[approve_expired deny_expired].include?(scenario))
            case scenario
            when :unique
              !@store.generate_device_code(client: @client).matches?(@device) &&
                !@store.generate_user_code(client: @client).matches?(@code)
            when :device then by_device.device_code.matches?(@device) && by_device.client.id == @client.id
            when :code then by_user.user_code.matches?(@code)
            when :unknown, :placeholder
              value = scenario == :unknown ? "unknown" : "[REDACTED]"
              @store.get_by_user_code(value).nil? && @store.get_by_device_code(value).nil?
            when :approve, :approve_user
              result = @store.approve(user_code: @code, user: @user)
              result.authorized? && result.user&.id == @user.id && by_device.authorized? && by_device.user&.id == @user.id
            when :approve_device
              @store.approve(device_code: @device, user: @user).authorized? && by_user.authorized?
            when :deny then @store.deny(device_code: @device).denied && by_device.denied
            when :deny_user then @store.deny(user_code: @code).denied && by_device.denied
            when :poll, :interval
              slower = by_device.interval + 5
              @store.update_last_polled(device_code: @device, interval: slower)
              !by_device.last_polled.nil? && by_device.interval == slower
            when :revoke then @store.revoke(device_code: @device) && !@store.revoke(device_code: @device)
            when :revoke_device then @store.revoke(device_code: @device) && gone?
            when :revoke_user then @store.revoke(user_code: @code) && gone?
            when :revoke_both then @store.revoke(user_code: @code) && !@store.revoke(device_code: @device)
            when :revoke_approved
              @store.approve(user_code: @code, user: @user)
              @store.revoke(user_code: @code) && gone?
            when :approve_claimed
              @store.revoke(device_code: @device) && refuses? { @store.approve(user_code: @code, user: @user) } && gone?
            when :deny_claimed
              @store.revoke(device_code: @device) && refuses? { @store.deny(user_code: @code) } && gone?
            when :approve_approved
              @store.approve(user_code: @code, user: @user)
              refuses? { @store.approve(user_code: @code, user: @other) } && by_device.user&.id == @user.id
            when :approve_denied
              @store.deny(user_code: @code)
              refuses? { @store.approve(user_code: @code, user: @user) } && by_device.denied
            when :deny_approved
              @store.approve(user_code: @code, user: @user)
              refuses? { @store.deny(user_code: @code) } && by_device.authorized? && !by_device.denied
            when :approve_expired then refuses? { @store.approve(user_code: @code, user: @user) } && !by_device.authorized?
            when :deny_expired then refuses? { @store.deny(user_code: @code) } && !by_device.denied
            else raise ArgumentError, "unknown device contract"
            end
          end

          private

          def save(expired: false)
            device = @store.generate_device_code(client: @client)
            code = @store.generate_user_code(client: @client)
            expires = expired ? @clock.now - 1 : @store.expires_at(client: @client)
            @device = device.expose
            @code = code.expose
            @store.save(DeviceAuthorization.new(client: @client, device_code: device, user_code: code,
                                                expires_at: expires, interval: @store.interval))
          end

          def by_device
            @store.get_by_device_code(@device) || raise("missing device record")
          end

          def by_user
            @store.get_by_user_code(@code) || raise("missing user record")
          end

          def gone?
            @store.get_by_device_code(@device).nil? && @store.get_by_user_code(@code).nil?
          end

          def refuses?
            yield
            false
          rescue DeviceDecisionError
            true
          end

          def compete(scenario)
            %i[device user both].all? do |shape|
              save
              results = Contracts.send(:race) do |i|
                device = shape == :device || (shape == :both && i.even?)
                key = device ? { device_code: @device } : { user_code: @code }
                if scenario == :race_revoke
                  @store.revoke(**key)
                else
                  @store.approve(**key, user: i % 4 < 2 ? @user : @other).user&.id
                end
              rescue DeviceDecisionError
                raise if scenario == :race_revoke

                nil
              end
              if scenario == :race_revoke
                results.count(true) == 1 && gone?
              else
                results.compact.size == 1 && by_device.user&.id == results.compact.first
              end
            end
          end

          def mixed
            [nil, 0, 0.001, 0.003].all? do |delay|
              save
              results = Contracts.send(:race) do |i|
                if i < 4
                  refuses? { @store.approve(user_code: @code, user: @user) }
                  false
                else
                  sleep(delay) if delay
                  @store.revoke(device_code: @device)
                end
              end
              results.count(true) == 1 && gone?
            end
          end
        end
        private_constant :Devices
      end
    end
  end
end
