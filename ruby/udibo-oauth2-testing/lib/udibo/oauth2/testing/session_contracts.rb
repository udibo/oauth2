# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # Adapter checks for BFF sessions and scoped refresh writes.
      module Contracts
        # Supply a fresh store accepting the requested absolute age in seconds.
        # @example
        #   Udibo::OAuth2::Testing::Contracts.session_store { |age| Udibo::OAuth2::MemorySessionStore.new(max_age: age) }
        def self.session_store(clock: Clock.new, &factory)
          now = clock.now
          refresh = Secret.new("refresh-1")
          row = { created_at: now, sub: "abc", sid: Secret.new("session"), user: { "name" => "Ada" }.freeze,
                  tokens: { "access_token" => Secret.new("access"), "refresh_token" => refresh }.freeze }.freeze
          changed = row.merge(tokens: { "access_token" => Secret.new("new"), "refresh_token" => Secret.new("rotated") })
          same = lambda do |actual, expected|
            actual && actual.except(:tokens, :sid) == expected.except(:tokens, :sid) &&
              expected.fetch(:sid).matches?(actual.fetch(:sid).expose) &&
              expected.fetch(:tokens).all? { |key, secret| secret.matches?(actual.fetch(:tokens).fetch(key).expose) }
          end
          rejected = lambda do |action|
            action.call
            false
          rescue Error => e
            e.code == "invalid_grant"
          end
          # @type var checks: Hash[String, ^(untyped) -> bool]
          checks = {
            "[contract:session-store/create-returns-non-empty-cookie]" => lambda do |store|
              id = store.create(row)
              !id.expose.empty?
            end,
            "[contract:session-store/read-returns-null-unknown-cookie]" => lambda do |store|
              store.read(Secret.new("unknown")).nil?
            end,
            "[contract:session-store/create-read-round-trips-session]" => lambda do |store|
              id = store.create(row)
              same.call(store.read(id), row)
            end,
            "[contract:session-store/preserves-createdat-which-carries-sessions]" => lambda do |store|
              id = store.create(row)
              store.update(id, changed)
              store.read(id).fetch(:created_at) == now
            end,
            "[contract:session-store/update-reflects-changes-subsequent-read]" => lambda do |store|
              id = store.create(row)
              next_id = store.update(id, changed)
              same.call(store.read(next_id), changed)
            end,
            "[contract:session-store/destroy-removes-session]" => lambda do |store|
              id = store.create(row)
              store.destroy(id)
              store.read(id).nil?
            end,
            "[contract:session-store/never-advertises-max-age-without]" => lambda do |store|
              age = store.max_age
              age.positive? && store.read(store.create(row.merge(created_at: now - age))).nil?
            end,
            "[contract:session-store/withrefreshlock-runs-refresh-session-time]" => lambda do |store|
              id = store.create(row)
              active = 0
              guard = Mutex.new
              race do
                store.with_refresh_lock(id) do
                  guard.synchronize { active += 1 }
                  Thread.pass
                  guard.synchronize { active -= 1 }
                end
              end.all?(&:zero?)
            end,
            "[contract:session-store/withrefreshlock-does-not-hold-up]" => lambda do |store|
              id = store.create(row)
              other = store.create(row)
              store.with_refresh_lock(id) do
                worker = Thread.new { store.with_refresh_lock(other) { :other } }
                begin
                  !worker.join(3).nil? && worker.value == :other
                ensure
                  worker.kill&.join if worker.alive?
                end
              end
            end,
            "[contract:session-store/withrefreshlock-lets-refresh-read-update]" => lambda do |store|
              id = store.create(row)
              store.with_refresh_lock(id) do
                same.call(store.read(id), row) && same.call(store.read(store.update(id, changed)), changed)
              end
            end,
            "[contract:session-store/withrefreshlock-lets-refresh-destroy-session]" => lambda do |store|
              id = store.create(row)
              store.with_refresh_lock(id) { store.destroy(id) }
              store.read(id).nil?
            end,
            "[contract:session-store/withrefreshlock-runs-refresh-was-waiting]" => lambda do |store|
              id = store.create(row)
              waiter_after_failure?(store, id)
            end,
            "[contract:session-store/withrefreshlock-releases-lock-refresh-throws]" => lambda do |store|
              id = store.create(row)
              begin
                store.with_refresh_lock(id) { raise ArgumentError, "holder" }
                false
              rescue ArgumentError => e
                e.message == "holder" && store.with_refresh_lock(id) { true }
              end
            end,
            "[contract:session-store/withrefreshlock-passes-lease-writes-session]" => lambda do |store|
              id = store.create(row)
              store.with_refresh_lock(id) { |lease| lease.update(changed) }
              same.call(store.read(id), changed)
            end,
            "[contract:session-store/withrefreshlocks-lease-refuses-write-or]" => lambda do |store|
              id = store.create(row)
              stale = store.with_refresh_lock(id) { |lease| lease }
              rejected.call(-> { stale.update(changed) }) && rejected.call(-> { stale.destroy(refresh) }) &&
                same.call(store.read(id), row)
            end,
            "[contract:session-store/withrefreshlocks-lease-cannot-act-later]" => lambda do |store|
              id = store.create(row)
              stale = store.with_refresh_lock(id) { |lease| lease }
              store.with_refresh_lock(id) do |current|
                rejected.call(-> { stale.update(changed) }) && rejected.call(-> { stale.destroy(refresh) }) &&
                  same.call(store.read(current.update(changed)), changed)
              end
            end,
            "[contract:session-store/withrefreshlocks-lease-destroys-session-only]" => lambda do |store|
              id = store.create(row)
              store.with_refresh_lock(id) do |lease|
                !lease.destroy(Secret.new("old")) && same.call(store.read(id), row) &&
                  lease.destroy(refresh) && store.read(id).nil?
              end
            end,
            "[contract:session-store/withrefreshlocks-lease-never-restores-destroyed]" => lambda do |store|
              id = store.create(row)
              store.with_refresh_lock(id) do |lease|
                store.destroy(id)
                rejected.call(-> { lease.update(changed) }) && store.read(id).nil?
              end
            end,
            "[contract:session-store/reports-max-age-was-built]" => lambda do |store|
              store.max_age == 60
            end,
            "[contract:session-store/stops-reading-session-older-than]" => lambda do |store|
              store.read(store.create(row.merge(created_at: now - 61))).nil?
            end
          }
          checked_cases(checks) { yield(60) }
        end

        def self.waiter_after_failure?(store, id)
          started = Queue.new
          # @type var waiter: Thread?
          waiter = nil
          begin
            store.with_refresh_lock(id) do
              waiter = Thread.new do
                started << true
                store.with_refresh_lock(id) { :next }
              end
              started.pop
              Thread.pass
              raise ArgumentError, "holder"
            end
            false
          rescue ArgumentError => e
            e.message == "holder" && !waiter.nil? && !waiter.join(3).nil? && waiter.value == :next
          ensure
            waiter&.kill&.join if waiter&.alive?
          end
        end
        private_class_method :waiter_after_failure?
      end
    end
  end
end
