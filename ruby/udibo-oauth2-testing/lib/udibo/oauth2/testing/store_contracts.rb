# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # Token storage contracts for application adapters.
      module Contracts
        # Check token-store cases. Supply fresh storage with both clients and both users registered.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   clients = kit::MemoryClientService.new
        #   users = kit::MemoryUserService.new
        #   model = Data.define(:id)
        #   app = clients.add(model.new("app"))
        #   second = clients.add(model.new("second"))
        #   user = users.add(model.new("owner"))
        #   other = users.add(model.new("other"))
        #   kit::Contracts.token_store(client: app, other_client: second, user: user, other_user: other) do |clock|
        #     kit::MemoryTokenStore.new(clients: clients, users: users, clock: clock)
        #   end
        def self.token_store(client:, other_client:, user:, other_user:)
          Tokens::TOKEN_STORE.to_h do |tag, scenario|
            id = tag.delete_prefix("[contract:").delete_suffix("]")
            [id, lambda do
              clock = ManualClock.new(now: Time.at(1_700_000_000))
              fixture = Tokens.new(yield(clock), client, other_client, user, other_user, clock)
              raise "Failed #{id}" unless fixture.run(scenario)

              true
            end]
          end
        end

        # Check token-rotation cases. Supply fresh storage with both clients and both users registered.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   clients = kit::MemoryClientService.new
        #   users = kit::MemoryUserService.new
        #   model = Data.define(:id)
        #   app = clients.add(model.new("app"))
        #   second = clients.add(model.new("second"))
        #   user = users.add(model.new("owner"))
        #   other = users.add(model.new("other"))
        #   kit::Contracts.token_rotation(client: app, other_client: second, user: user, other_user: other) do |clock|
        #     kit::MemoryTokenStore.new(clients: clients, users: users, clock: clock)
        #   end
        def self.token_rotation(client:, other_client:, user:, other_user:)
          Tokens::TOKEN_ROTATION.to_h do |tag, scenario|
            id = tag.delete_prefix("[contract:").delete_suffix("]")
            [id, lambda do
              clock = ManualClock.new(now: Time.at(1_700_000_000))
              fixture = Tokens.new(yield(clock), client, other_client, user, other_user, clock)
              raise "Failed #{id}" unless fixture.run(scenario)

              true
            end]
          end
        end

        # Check token-reader cases. Supply fresh storage with both clients and both users registered.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   clients = kit::MemoryClientService.new
        #   users = kit::MemoryUserService.new
        #   model = Data.define(:id)
        #   app = clients.add(model.new("app"))
        #   second = clients.add(model.new("second"))
        #   user = users.add(model.new("owner"))
        #   other = users.add(model.new("other"))
        #   kit::Contracts.token_reader(client: app, other_client: second, user: user, other_user: other) do |clock|
        #     kit::MemoryTokenStore.new(clients: clients, users: users, clock: clock)
        #   end
        def self.token_reader(client:, other_client:, user:, other_user:)
          Tokens::TOKEN_READER.to_h do |tag, scenario|
            id = tag.delete_prefix("[contract:").delete_suffix("]")
            [id, lambda do
              clock = ManualClock.new(now: Time.at(1_700_000_000))
              fixture = Tokens.new(yield(clock), client, other_client, user, other_user, clock)
              raise "Failed #{id}" unless fixture.run(scenario)

              true
            end]
          end
        end

        # Check token-exchange cases. Supply fresh storage with both clients and both users registered.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   clients = kit::MemoryClientService.new
        #   users = kit::MemoryUserService.new
        #   model = Data.define(:id)
        #   app = clients.add(model.new("app"))
        #   second = clients.add(model.new("second"))
        #   user = users.add(model.new("owner"))
        #   other = users.add(model.new("other"))
        #   kit::Contracts.token_exchange(client: app, other_client: second, user: user, other_user: other) do |clock|
        #     kit::MemoryTokenStore.new(clients: clients, users: users, clock: clock)
        #   end
        def self.token_exchange(client:, other_client:, user:, other_user:)
          Tokens::TOKEN_EXCHANGE.to_h do |tag, scenario|
            id = tag.delete_prefix("[contract:").delete_suffix("]")
            [id, lambda do
              clock = ManualClock.new(now: Time.at(1_700_000_000))
              fixture = Tokens.new(yield(clock), client, other_client, user, other_user, clock)
              raise "Failed #{id}" unless fixture.run(scenario)

              true
            end]
          end
        end

        # Check dpop-token-storage cases. Supply fresh storage with both clients and both users registered.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   clients = kit::MemoryClientService.new
        #   users = kit::MemoryUserService.new
        #   model = Data.define(:id)
        #   app = clients.add(model.new("app"))
        #   second = clients.add(model.new("second"))
        #   user = users.add(model.new("owner"))
        #   other = users.add(model.new("other"))
        #   kit::Contracts.dpop_token_storage(client: app, other_client: second, user: user, other_user: other) do |clock|
        #     kit::MemoryTokenStore.new(clients: clients, users: users, clock: clock)
        #   end
        def self.dpop_token_storage(client:, other_client:, user:, other_user:)
          Tokens::DPOP_TOKEN_STORAGE.to_h do |tag, scenario|
            id = tag.delete_prefix("[contract:").delete_suffix("]")
            [id, lambda do
              clock = ManualClock.new(now: Time.at(1_700_000_000))
              fixture = Tokens.new(yield(clock), client, other_client, user, other_user, clock)
              raise "Failed #{id}" unless fixture.run(scenario)

              true
            end]
          end
        end

        # Fresh fixtures and checks for the four storage suites.
        class Tokens
          # Failure injection before the store can claim the predecessor.
          class Unpersistable < RefreshToken
            def refresh_token
              raise IOError, "forced persistence failure"
            end
          end

          TOKEN_ROTATION = {
            "[contract:token-rotation/refuses-rotate-member-family-revoked]" => :revoked_first,
            "[contract:token-rotation/leaves-no-live-member-family]" => :family_race,
            "[contract:token-rotation/leaves-no-live-member-code]" => :code_race,
            "[contract:token-rotation/leaves-no-live-member-users]" => :user_race,
            "[contract:token-rotation/leaves-no-live-member-revoke]" => :revoke_race,
            "[contract:token-rotation/revokes-successor-rotation-committed-before]" => :revoked_last,
            "[contract:token-rotation/gives-concurrent-rotations-refresh-token]" => :compete,
            "[contract:token-rotation/leaves-parent-live-persists-nothing]" => :prepare_failure
          }.freeze
          TOKEN_STORE = {
            "[contract:token-store/preserves-exact-resource-through-save]" =>
              :resource,
            "[contract:token-store/resource-bound-refresh/preserves-exact-resource-through-save]" =>
              :pair_resource,
            "[contract:token-store/resource-bound-refresh/preserves-exact-resource-rotations-successor]" =>
              :rotated_resource,
            "[contract:token-store/save-gettoken/round-trips-access-only-token]" =>
              :access,
            "[contract:token-store/save-gettoken/returns-undefined-unknown-access-token]" =>
              :unknown,
            "[contract:token-store/save-gettoken/finds-nothing-by-placeholder-access-token]" =>
              :placeholder,
            "[contract:token-store/tokens-no-user/round-trips-token-no-user]" =>
              :client_only,
            "[contract:token-store/tokens-no-user/revokes-token-no-user]" =>
              :revoke_client,
            "[contract:token-store/save-getrefreshtoken/round-trips-refresh-token]" =>
              :refresh,
            "[contract:token-store/save-getrefreshtoken/returns-undefined-unknown-refresh-token]" =>
              :refresh_unknown,
            "[contract:token-store/save-getrefreshtoken/finds-nothing-by-placeholder-refresh-token]" =>
              :refresh_placeholder,
            "[contract:token-store/revoke/revokes-access-token-string]" =>
              :revoke_access,
            "[contract:token-store/revoke/revokes-refresh-token-string-hint]" =>
              :revoke_refresh,
            "[contract:token-store/revoke/returns-false-unknown-token-string]" =>
              :revoke_unknown,
            "[contract:token-store/revoke/answers-true-only-call-removed]" =>
              :revoke_twice,
            "[contract:token-store/revoke/claims-saved-refresh-token-exactly]" =>
              :race,
            "[contract:token-store/revokebyuser/revokes-every-access-refresh-token]" =>
              :owner,
            "[contract:token-store/revokebyuser/keeps-users-families-revoked-after]" =>
              :owner_family,
            "[contract:token-store/revokebyuser/answers-false-user-no-tokens]" =>
              :owner_unknown,
            "[contract:token-store/revokecode/revokes-every-token-issued-under]" =>
              :code,
            "[contract:token-store/revokecode/returns-false-no-tokens-were]" =>
              :no_code,
            "[contract:token-store/revokecode/revokes-nothing-client-other-than]" =>
              :wrong_client,
            "[contract:token-store/revokecode/revokes-client-codes-tokens-were]" =>
              :right_client,
            "[contract:token-store/revokecode/revokes-nothing-rotated-family-client]" =>
              :rotated_client,
            "[contract:token-store/revokecode/revokes-nothing-codeverifierhash-other-than]" =>
              :wrong_hash,
            "[contract:token-store/revokecode/revokes-codeverifierhash-codes-tokens-were]" =>
              :right_hash,
            "[contract:token-store/revokecode/revokes-nothing-another-client-presents]" =>
              :wrong_both,
            "[contract:token-store/revokecode/revokes-nothing-codeverifierhash-codes-tokens]" =>
              :missing_hash,
            "[contract:token-store/revokecode/revokes-code-saved-codeverifierhash-none]" =>
              :authenticated,
            "[contract:token-store/revokecode/revokes-nothing-rotated-family-codeverifierhash]" =>
              :rotated_hash,
            "[contract:token-store/refresh-token-rotation/keeps-rotated-out-refresh-token]" =>
              :tombstone,
            "[contract:token-store/refresh-token-rotation/does-not-report-live-refresh]" =>
              :active,
            "[contract:token-store/refresh-token-rotation/returns-undefined-refresh-token-was]" =>
              :unknown_tombstone,
            "[contract:token-store/refresh-token-rotation/revokes-every-live-member-replayed]" =>
              :family,
            "[contract:token-store/refresh-token-rotation/leaves-other-families-untouched]" =>
              :unrelated,
            "[contract:token-store/refresh-token-rotation/returns-false-family-has-no]" =>
              :empty_family,
            "[contract:token-store/refresh-token-rotation/rotates-call-parent-spent-stamped]" =>
              :rotate,
            "[contract:token-store/refresh-token-rotation/refuses-rotate-refresh-token-no]" =>
              :lost_rotate,
            "[contract:token-store/refresh-token-rotation/finds-rotated-out-tokens-family]" =>
              :tombstone_family,
            "[contract:token-store/refresh-token-rotation/revokes-rotated-successors-replayed-codes]" =>
              :code_family,
            "[contract:token-store/refresh-token-rotation/leaves-rotatedat-unset-token-revoked]" =>
              :revoked_stamp,
            "[contract:token-store/refresh-token-rotation/reports-whether-family-still-has]" =>
              :live,
            "[contract:token-store/refresh-token-rotation/does-not-count-expired-refresh]" =>
              :expired,
            "[contract:token-store/refresh-token-rotation/returns-tombstone-token-inside-replay]" =>
              :grace_family,
            "[contract:token-store/refresh-token-rotation/judges-rotated-out-token-inside]" =>
              :grace
          }.freeze
          TOKEN_READER = {
            "[contract:token-reader/echoes-back-access-token-was]" =>
              :echo,
            "[contract:token-reader/projects-client-token-was-issued]" =>
              :client,
            "[contract:token-reader/projects-user-token-was-issued]" =>
              :user,
            "[contract:token-reader/exposes-granted-scope]" =>
              :scope,
            "[contract:token-reader/exposes-expiry-date-token-carries]" =>
              :expiry,
            "[contract:token-reader/resolves-undefined-tokens-cannot-validate]" =>
              :missing
          }.freeze
          TOKEN_EXCHANGE = {
            "[contract:token-exchange/round-trips-nested-actor-chain]" =>
              :actor,
            "[contract:token-exchange/leaves-token-saved-without-actor]" =>
              :no_actor,
            "[contract:token-exchange/ends-exchanged-tokens-recursively-subject]" =>
              :descendants,
            "[contract:token-exchange/keeps-subject-exchanged-token-revoked]" =>
              :subject
          }.freeze
          DPOP_TOKEN_STORAGE = {
            "[contract:dpop-token-storage/keeps-bound-tokens-confirmation-through]" =>
              :bound,
            "[contract:dpop-token-storage/reads-token-saved-without-confirmation]" =>
              :unbound
          }.freeze

          def initialize(store, client, other_client, user, other_user, clock)
            @store = store
            @client = client
            @other_client = other_client
            @user = user
            @other_user = other_user
            @clock = clock
            @scope = Scope.parse("read write")
            @deadline = clock.now + 60
            @resource = "https://api.example/A%2Fb/"
          end

          def run(scenario)
            case scenario
            when :revoked_first, :revoked_last, :family_race, :code_race, :user_race, :revoke_race, :compete,
                 :prepare_failure
              concurrent_rotation(scenario)
            when :echo, :client, :user, :scope, :expiry, :missing, :access, :unknown, :placeholder, :no_actor, :unbound
              @store.save(access)
              case scenario
              when :echo then read.access_token.matches?("a")
              when :client then read.client.id == @client.id
              when :user then read.user&.id == @user.id
              when :scope then read.scope == @scope
              when :expiry then read.access_token_expires_at == @deadline
              when :missing, :unknown then @store.get_token("unknown").nil?
              when :placeholder then @store.get_token("[REDACTED]").nil?
              when :no_actor then read.actor.nil?
              when :unbound then read.confirmation.nil?
              when :access
                read.access_token.matches?("a") && read.client.id == @client.id && read.user&.id == @user.id &&
                  read.scope == @scope && read.access_token_expires_at == @deadline
              end
            when :resource
              @store.save(access(resource: @resource))
              @store.save(access("b", user: nil, resource: @resource))
              read.resource == @resource && read("b").resource == @resource
            when :client_only, :revoke_client
              @store.save(access(user: nil))
              return nil.equal?(read.user) && read.client.id == @client.id if scenario == :client_only

              @store.revoke("a") && @store.get_token("a").nil?
            when :bound
              binding = { "jkt" => "example" }
              saved = @store.save_refresh_token(pair(confirmation: binding))
              saved.confirmation == binding && read.confirmation == binding && refresh.confirmation == binding
            when :actor, :descendants, :subject
              actor = { "sub" => "one", "act" => { "sub" => "two" } }
              parent = OpenSSL::Digest::SHA256.hexdigest("a")
              @store.save(access)
              @store.save(access("b", actor: actor, exchanged_from: parent))
              @store.save(access("c", exchanged_from: OpenSSL::Digest::SHA256.hexdigest("b")))
              return read("b").actor == actor && read("b").exchanged_from == parent if scenario == :actor
              return @store.revoke("b") && read.access_token.matches?("a") if scenario == :subject

              read("c") && @store.revoke("a") && @store.get_token("c").nil? && @store.get_token("b").nil?
            when :owner, :owner_family
              @store.save_refresh_token(pair)
              @store.save(access("b"))
              @store.save_refresh_token(pair("c", family_id: "other", user: @other_user))
              return false unless @store.revoke_by_user(@user.id) && gone? && @store.get_token("b").nil?

              @store.save_refresh_token(pair("d"))
              gone?("d") && refresh("c").user&.id == @other_user.id && read("c").user&.id == @other_user.id
            when :owner_unknown then !@store.revoke_by_user("unknown")
            when :code, :no_code, :wrong_client, :right_client, :rotated_client, :wrong_hash, :right_hash,
                 :wrong_both, :missing_hash, :authenticated, :rotated_hash, :code_family
              replay(scenario)
            else rotation(scenario)
            end
          end

          private

          def access(value = "a", **)
            Token.new(access_token: Secret.new(value), client: @client, user: @user,
                      scope: @scope, access_token_expires_at: @deadline, **)
          end

          def pair(value = "a", **)
            RefreshToken.new(access_token: Secret.new(value), refresh_token: Secret.new("refresh-#{value}"),
                             client: @client, user: @user, scope: @scope, access_token_expires_at: @deadline,
                             refresh_token_expires_at: @deadline, family_id: "family", family_created_at: @clock.now,
                             resource: @resource, **)
          end

          def read(value = "a")
            @store.get_token(value) || raise("expected access token")
          end

          def refresh(value = "a")
            @store.get_refresh_token("refresh-#{value}") || raise("expected refresh token")
          end

          def revoked
            @store.get_revoked_refresh_token("refresh-a") || raise("expected revoked record")
          end

          def gone?(value = "a")
            @store.get_token(value).nil? && @store.get_refresh_token("refresh-#{value}").nil?
          end

          def concurrent_rotation(scenario)
            parent = @store.save_refresh_token(pair(code: Secret.new("code")))
            successor = pair("b")
            case scenario
            when :revoked_first
              @store.revoke_family("family") && @store.rotate(parent, successor).nil? && gone? && gone?("b")
            when :revoked_last
              @store.rotate(parent, successor) && @store.revoke_family("family") && gone? && gone?("b")
            when :prepare_failure
              invalid = Unpersistable.new(client: @client, user: @user, access_token: Secret.new("invalid"),
                                          refresh_token: Secret.new("invalid-refresh"), family_id: "family")
              begin
                return false if @store.rotate(parent, invalid)
              rescue IOError
                # The store rejected the write during preparation.
              end
              refresh && @store.get_token("invalid").nil? && @store.rotate(parent, successor)
            when :compete
              results = Contracts.send(:race) { |i| @store.rotate(parent, pair("next-#{i}")) }
              gone? && results.compact.size == 1 && results.each_with_index.all? do |winner, i|
                name = "next-#{i}"
                winner ? read(name) && refresh(name) : gone?(name)
              end
            else
              Contracts.send(:race, count: 2) do |i|
                if i.zero?
                  @store.rotate(parent, successor)
                else
                  case scenario
                  when :family_race then @store.revoke_family("family")
                  when :code_race then @store.revoke_code("code")
                  when :user_race then @store.revoke_by_user(@user.id)
                  when :revoke_race
                    unless @store.revoke("refresh-a", token_type: :refresh_token)
                      tombstone = revoked
                      @store.revoke_family(tombstone.family_id || raise) if tombstone.rotated_at
                    end
                  end
                end
              end
              gone? && gone?("b")
            end
          end

          def rotation(scenario)
            expires = scenario == :expired ? @clock.now : @deadline
            current = @store.save_refresh_token(pair(refresh_token_expires_at: expires))
            case scenario
            when :pair_resource
              current.resource == @resource && read.resource == @resource && refresh.resource == @resource
            when :refresh
              refresh.refresh_token.matches?("refresh-a") && refresh.user&.id == @user.id &&
                refresh.client.id == @client.id && refresh.scope == @scope && refresh.refresh_token_expires_at == @deadline
            when :refresh_unknown then @store.get_refresh_token("unknown").nil?
            when :refresh_placeholder then @store.get_refresh_token("[REDACTED]").nil?
            when :revoke_access then @store.revoke("a") && gone?
            when :revoke_refresh then @store.revoke("refresh-a", token_type: :refresh_token) && gone?
            when :revoke_unknown then !@store.revoke("unknown")
            when :revoke_twice then @store.revoke("a") && !@store.revoke("a")
            when :race
              results = Contracts.send(:race) { @store.revoke("refresh-a", token_type: :refresh_token) }
              results.count(true) == 1 && gone?
            when :active then @store.get_revoked_refresh_token("refresh-a").nil?
            when :unknown_tombstone then @store.get_revoked_refresh_token("unknown").nil?
            when :family, :unrelated
              @store.save_refresh_token(pair("b"))
              @store.save_refresh_token(pair("c", family_id: "other"))
              @store.revoke_family("family") && gone? && gone?("b") && refresh("c") && read("c")
            when :empty_family then !@store.revoke_family("missing")
            when :revoked_stamp then @store.revoke("a") && revoked.rotated_at.nil?
            when :live
              @store.live_refresh_token?("family") && @store.revoke("a") && !@store.live_refresh_token?("family")
            when :expired then !@store.live_refresh_token?("family")
            else
              return false unless @store.rotate(current, pair("b"))

              case scenario
              when :rotated_resource then revoked.resource == @resource && refresh("b").resource == @resource
              when :tombstone then revoked.family_id == "family" && revoked.refresh_token.matches?("refresh-a")
              when :rotate then gone? && revoked.rotated_at == @clock.now && read("b") && refresh("b")
              when :lost_rotate then @store.rotate(current, pair("c")).nil? && gone?("c") && refresh("b")
              when :tombstone_family then @store.revoke_family(revoked.family_id || raise) && gone?("b")
              when :grace_family
                @store.within_replay_grace?(revoked, grace_seconds: 1) &&
                  @store.revoke_family(revoked.family_id || raise) && gone?("b")
              when :grace
                return false unless @store.within_replay_grace?(revoked, grace_seconds: 1)

                @clock.advance(milliseconds: 1001)
                !@store.within_replay_grace?(revoked, grace_seconds: 1)
              end
            end
          end

          def replay(scenario)
            hash = scenario == :missing_hash ? nil : "verifier"
            code = Secret.new("code")
            first = @store.save_refresh_token(pair(code: code, code_verifier_hash: hash))
            @store.save(access("b", code: code, code_verifier_hash: hash))
            @store.save_refresh_token(pair("c", family_id: "unrelated"))
            case scenario
            when :no_code then !@store.revoke_code("unknown")
            when :code then @store.revoke_code("code") && gone? && @store.get_token("b").nil? && read("c")
            when :wrong_client, :right_client
              !@store.revoke_code("code", client: @other_client) && read && refresh &&
                @store.revoke_code("code", client: @client) && gone?
            when :wrong_hash, :right_hash
              !@store.revoke_code("code", code_verifier_hash: "wrong") && read && refresh &&
                @store.revoke_code("code", code_verifier_hash: hash) && gone?
            when :wrong_both
              !@store.revoke_code("code", client: @other_client, code_verifier_hash: hash) && read && refresh
            when :missing_hash then !@store.revoke_code("code", code_verifier_hash: "other") && read && refresh
            when :authenticated then @store.revoke_code("code", client: @client) && gone?
            else
              return false unless @store.rotate(first, pair("d"))

              case scenario
              when :rotated_client then !@store.revoke_code("code", client: @other_client) && read("d") && refresh("d")
              when :rotated_hash then !@store.revoke_code("code", code_verifier_hash: "wrong") && read("d") && refresh("d")
              when :code_family then @store.revoke_code("code") && gone?("d") && refresh("c")
              end
            end
          end
        end
        private_constant :Tokens
      end
    end
  end
end
