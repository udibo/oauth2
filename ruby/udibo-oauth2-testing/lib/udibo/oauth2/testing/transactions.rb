# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # Adapter tests for rollback, claim contention and independent handles.
      module Contracts
        # Supply a fresh fixture for each test. It receives the injected clock
        # and a hook called with (:before or :claimed, :rotation, :code or :device).
        # Return an object with client, user, server and open. The open block
        # receives tokens, codes and devices and must close them on exit.
        # @example
        #   Udibo::OAuth2::Testing::Contracts.transactions { |clock, hook| raise "supply fixture" }.keys
        def self.transactions(&factory)
          Transactions::CASES.to_h do |tag, pair|
            id = tag.delete_prefix("[contract:").delete_suffix("]")
            [id, lambda do
              raise "Failed #{id}" unless Transactions.new(pair.first, factory).run(pair.last)

              true
            end]
          end
        end

        # The barrier is armed only after fixture setup. A timeout always
        # fails the test and releases the holder for teardown.
        class Transactions
          CASES = {
            "[contract:code-exchange/revokes-exchanged-token-codes-own]" => %i[code replay],
            "[contract:code-exchange/leaves-no-live-token-code]" => %i[code grant_race],
            "[contract:code-exchange/refuses-second-exchange-starts-first]" => %i[code compete],
            "[contract:code-exchange/does-not-hold-exchange-another]" => %i[code parallel],
            "[contract:code-exchange/leaves-code-claimable-persists-nothing]" => %i[code prepare],
            "[contract:code-exchange/rolls-claim-back-insert-fails]" => %i[code rollback],
            "[contract:code-exchange/independent-handles/exchanges-code-after-writer-closes]" => %i[code survive],
            "[contract:code-exchange/independent-handles/hands-code-exactly-n-handles]" => %i[code handles],
            "[contract:device-code-exchange/refuses-second-exchange-starts-first]" => %i[device compete],
            "[contract:device-code-exchange/leaves-authorization-claimable-persists-nothing]" => %i[device prepare],
            "[contract:device-code-exchange/rolls-claim-back-insert-fails]" => %i[device rollback],
            "[contract:device-code-exchange/independent-handles/exchanges-authorization-after-writer-closes]" => %i[device
                                                                                                                    survive],
            "[contract:device-code-exchange/independent-handles/hands-authorization-exactly-n-handles]" => %i[device
                                                                                                              handles],
            "[contract:token-rotation/refuses-second-rotation-starts-first]" => %i[rotation compete],
            "[contract:token-rotation/answers-refresh-loses-claim-concurrent]" => %i[rotation lose_claim],
            "[contract:token-rotation/answers-replay-arrives-rotation-held]" => %i[rotation grant_race],
            "[contract:token-rotation/does-not-hold-rotation-another]" => %i[rotation parallel],
            "[contract:token-rotation/rolls-claim-back-insert-fails]" => %i[rotation rollback],
            "[contract:token-rotation/independent-handles/rotates-token-after-writer-closes]" => %i[rotation survive],
            "[contract:token-rotation/independent-handles/one-successor-n-handles]" => %i[rotation handles]
          }.freeze

          # Fail at the persistence boundary before reserving a credential.
          class Broken < Token
            def access_token
              raise IOError, "forced preparation failure"
            end
          end

          def initialize(kind, factory)
            @kind = kind
            @clock = ManualClock.new(now: Time.at(1_700_000_000))
            @fixture = factory.call(@clock, method(:observe))
            @identity = { client: @fixture.client, user: @fixture.user }
            @held = Queue.new
            @release = Queue.new
            @contending = Queue.new
            @verifier = Secret.new("x" * 43)
          end

          def run(scenario)
            first = seed("parent")
            case scenario
            when :survive
              commit(first, "won") && spent?("parent") && live?("won")
            when :handles
              results = Contracts.send(:race) { |i| commit(first, "child-#{i}") }
              results.count(true) == 1 && spent?("parent") &&
                results.each_with_index.all? { |won, i| live?("child-#{i}") == won }
            when :prepare, :rollback
              failure(first, scenario)
            when :replay
              grant_replay(grant, grant)
            when :grant_race
              replies = overlap(-> { grant }, -> { grant })
              grant_replay(replies.first, replies.last)
            when :lose_claim
              replies = overlap(-> { commit(first, "won") }, -> { grant })
              replies.first && refused?(replies.last) && live?("won") && spent?("parent")
            when :compete
              results = overlap(-> { commit(first, "won") }, -> { commit(first, "lost") })
              results == [true, false] && spent?("parent") && live?("won") && !live?("lost")
            when :parallel
              other = seed("another")
              results = overlap(-> { commit(first, "won") }, -> { commit(other, "other") }, parallel: true)
              results == [true, true] && live?("won") && live?("other")
            end
          end

          private

          def observe(phase, kind)
            return unless kind == @kind

            if phase == :claimed && @fault
              @fault = false
              raise IOError, "forced failure after claim"
            end
            return unless @armed

            if phase == :claimed && @held.empty? && !@started
              @started = true
              @held << true
              @release.pop
            elsif phase == :before && @started
              @contending << true
            end
          end

          def overlap(first, second, parallel: false)
            @armed = true
            holder = Thread.new { first.call }
            raise "claim barrier not reached" unless @held.pop(timeout: 3)

            contender = Thread.new { second.call }
            raise "second operation did not reach claim" unless @contending.pop(timeout: 3)
            raise "unrelated operation stalled" if parallel && !contender.join(3)

            @release.close
            raise "claim did not settle" unless holder.join(3) && contender.join(3)

            [holder.value, contender.value]
          ensure
            @release.close
            [holder, contender].compact.each { |worker| worker.kill&.join if worker.alive? }
          end

          def grant
            data = if @kind == :rotation
                     { grant_type: "refresh_token", refresh_token: "refresh-parent" }
                   else
                     { grant_type: "authorization_code", code: "parent", code_verifier: @verifier.expose }
                   end
            request = Request.new(method: "POST", url: "https://issuer.example/token",
                                  headers: [["content-type", "application/x-www-form-urlencoded"]],
                                  body: URI.encode_www_form(data.merge(client_id: @fixture.client.id)))
            @fixture.server.call(request)
          end

          def refused?(reply)
            reply.status == 400 && JSON.parse(reply.body)["error"] == "invalid_grant"
          end

          def grant_replay(winner, loser)
            return false unless winner.status == 200 && refused?(loser)

            result = JSON.parse(winner.body)
            @fixture.open do |tokens, _, _|
              access = tokens.get_token(result.fetch("access_token"))
              refresh = tokens.get_refresh_token(result.fetch("refresh_token"))
              @kind == :rotation ? !access.nil? && !refresh.nil? : access.nil? && refresh.nil?
            end
          end

          def failure(record, scenario)
            @fault = scenario == :rollback
            begin
              return false if commit(record, "failed", broken: scenario == :prepare)
            rescue IOError
              # The adapter can also report the refusal as a result.
            end
            !@fault && !spent?("parent") && !live?("failed") && commit(record, "retry") && live?("retry")
          end

          def pair(name, family)
            RefreshToken.new(**@identity, access_token: Secret.new(name), refresh_token: Secret.new("refresh-#{name}"),
                                          family_id: family, family_created_at: @clock.now,
                                          access_token_expires_at: @clock.now + 60,
                                          refresh_token_expires_at: @clock.now + 120)
          end

          def seed(name)
            @fixture.open do |tokens, codes, devices|
              case @kind
              when :rotation
                tokens.save_refresh_token(pair(name, name))
              when :code
                codes.save(AuthorizationCode.new(**@identity, code: Secret.new(name), expires_at: @clock.now + 60,
                                                              challenge: Crypto.challenge(@verifier),
                                                              challenge_method: "S256"))
              when :device
                devices.save(DeviceAuthorization.new(client: @fixture.client, device_code: Secret.new(name),
                                                     user_code: Secret.new("user-#{name}"), expires_at: @clock.now + 60))
                devices.approve(device_code: name, user: @fixture.user)
                devices.get_by_device_code(name)
              end
            end
          end

          def commit(record, name, broken: false)
            @fixture.open do |tokens, _, _|
              next !tokens.rotate(record, pair(name, record.family_id)).nil? if @kind == :rotation

              token = (broken ? Broken : Token).new(**@identity, access_token: Secret.new(name),
                                                                 access_token_expires_at: @clock.now + 60)
              result = if @kind == :code
                         tokens.exchange_code(record.code.expose, authorization: record, token: token)
                       else
                         tokens.exchange_device_code(record.device_code.expose, authorization: record, token: token)
                       end
              raise result.error if result.outcome == :refused

              result.outcome == :exchanged
            end
          end

          def spent?(name)
            @fixture.open do |tokens, codes, devices|
              case @kind
              when :rotation then tokens.get_refresh_token("refresh-#{name}").nil?
              when :code then codes.get(name).nil?
              when :device then devices.get_by_device_code(name).nil?
              end
            end
          end

          def live?(name)
            @fixture.open do |tokens, _, _|
              access = !tokens.get_token(name).nil?
              if @kind == :rotation && access != !tokens.get_refresh_token("refresh-#{name}").nil?
                raise "partial refresh publication"
              end

              access
            end
          end
        end
        private_constant :Transactions
      end
    end
  end
end
