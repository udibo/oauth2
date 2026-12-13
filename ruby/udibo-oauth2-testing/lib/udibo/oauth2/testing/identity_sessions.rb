# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # Check user-scoped sessions through an application-provided fixture.
      module Contracts
        # Supply a fresh fixture with service, add_session(owner, summary, state)
        # and live?(id). Owners are "a" and "b", and ids are decimal strings.
        # @example
        #   Udibo::OAuth2::Testing::Contracts.revocable_session_service { raise "supply fixture" }.keys
        def self.revocable_session_service(clock: Clock.new, &)
          seed = session_seed(clock)
          ended = ->(fixture) { %w[1 2 3].none? { |id| fixture.live?(id) } && fixture.live?("4") }
          # @type var checks: Hash[String, ^(untyped) -> bool]
          checks = {
            "[contract:revocable-session-service/reports-zero-users-without-sessions]" => lambda do |fixture|
              fixture.service.revoke_all_by_user("a").zero? && fixture.service.revoke_others("a", "99").zero?
            end,
            "[contract:revocable-session-service/revokes-all-selected-users-sessions]" => lambda do |fixture|
              seed.call(fixture)
              fixture.service.revoke_all_by_user("a") == 3 && ended.call(fixture) &&
                fixture.service.revoke_all_by_user("a").zero?
            end,
            "[contract:revocable-session-service/keeps-only-selected-current-session]" => lambda do |fixture|
              seed.call(fixture)
              fixture.service.revoke_others("a", "2") == 2 && !fixture.live?("1") && fixture.live?("2") &&
                !fixture.live?("3") && fixture.live?("4") && fixture.service.revoke_others("a", "2").zero?
            end,
            "[contract:revocable-session-service/foreign-keepsessionid-cannot-exempt-selected]" => lambda do |fixture|
              seed.call(fixture)
              fixture.service.revoke_others("a", "4") == 3 && ended.call(fixture)
            end,
            "[contract:revocable-session-service/does-not-double-count-concurrent]" => lambda do |fixture|
              seed.call(fixture)
              counts = race { fixture.service.revoke_all_by_user("a") }
              counts.all? { |value| value.is_a?(Integer) && value >= 0 } && counts.sum == 3 && ended.call(fixture)
            end
          }
          checked_cases(checks, &)
        end

        # Supply a revocation fixture whose service also lists safe session summaries.
        # Seed states include :live, :revoked, :expired and :idle_timed_out.
        # @example
        #   Udibo::OAuth2::Testing::Contracts.listable_session_service { raise "supply fixture" }.keys
        def self.listable_session_service(clock: Clock.new, &)
          seed = session_seed(clock)
          # @type var checks: Hash[String, ^(untyped) -> bool]
          checks = {
            "[contract:listable-session-service/returns-empty-list-user-without]" => lambda do |fixture|
              fixture.service.list_by_user("a").empty?
            end,
            "[contract:listable-session-service/lists-only-owners-live-sessions]" => lambda do |fixture|
              rows = seed.call(fixture)
              %i[revoked expired idle_timed_out].each_with_index do |state, index|
                fixture.add_session("a", rows.first.merge(id: (index + 5).to_s), state)
              end
              expected = [rows[1], rows[2], rows[0]]
              actual = fixture.service.list_by_user("a")
              actual.size == 3 && actual.zip(expected).all? do |item, original|
                item.slice(:id, :created_at, :last_seen_at) == original.slice(:id, :created_at, :last_seen_at) &&
                  item == original.slice(*item.keys)
              end && fixture.service.list_by_user("b") == [rows[3]]
            end,
            "[contract:listable-session-service/removes-revoked-sessions-from-authoritative]" => lambda do |fixture|
              rows = seed.call(fixture)
              service = fixture.service
              service.revoke_others("a", "1") == 2 && service.list_by_user("a") == [rows.first] &&
                !fixture.live?("2") && service.revoke_all_by_user("a") == 1 &&
                service.list_by_user("a").empty? && service.list_by_user("b") == [rows.last]
            end
          }
          checked_cases(checks, &)
        end

        def self.session_seed(clock)
          lambda do |fixture|
            now = clock.now
            [30, 1, 2, 30].each_with_index.map do |age, index|
              row = { id: (index + 1).to_s, created_at: now - 60, last_seen_at: now - age }
              if index == 1
                row[:user_agent] = "contract-browser"
                row[:location] = "Example City, US"
              end
              fixture.add_session(index == 3 ? "b" : "a", row.freeze, :live)
              row
            end
          end
        end
        private_class_method :session_seed
      end
    end
  end
end
