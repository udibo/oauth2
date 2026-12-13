# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # Exercise single-use authorization state across requests and handles.
      module Contracts
        # Supply fresh storage. The optional opener takes the fixture and yields
        # an independently closable handle to the same backing store.
        # @example
        #   Udibo::OAuth2::Testing::Contracts.auth_request_storage { Udibo::OAuth2::MemoryAuthRequestStorage.new }
        def self.auth_request_storage(open_handle: nil, clock: Clock.new, &)
          a = Secret.new("first")
          b = Secret.new("second")
          now = clock.now
          first = { code_verifier: Secret.new("verifier"), created_at: now, scope: "openid", scope_forwarded: false,
                    max_age: 0, return_to: "/home", replaces_session: Secret.new("session") }.freeze
          second = { code_verifier: Secret.new("another"), created_at: now - 7200 }.freeze
          same = lambda do |actual, expected|
            actual && actual.keys.sort == expected.keys.sort && expected.all? do |key, value|
              value.is_a?(Secret) ? actual[key].is_a?(Secret) && value.matches?(actual[key].expose) : value == actual[key]
            end
          end
          # @type var checks: Hash[String, ^(untyped) -> bool]
          checks = {
            "[contract:auth-request-storage/set-get-delete/returns-null-unknown-state]" => lambda do |store|
              store.get(a).nil?
            end,
            "[contract:auth-request-storage/set-get-delete/round-trips-every-field-stored]" => lambda do |store|
              store.set(a, first)
              same.call(store.get(a), first)
            end,
            "[contract:auth-request-storage/set-get-delete/returns-recorded-maxage-null-null]" => lambda do |store|
              row = first.merge(max_age: nil)
              store.set(a, row)
              same.call(store.get(a), row)
            end,
            "[contract:auth-request-storage/set-get-delete/keeps-records-under-different-states]" => lambda do |store|
              store.set(a, first)
              store.set(b, second)
              same.call(store.get(a), first) && same.call(store.get(b), second)
            end,
            "[contract:auth-request-storage/set-get-delete/deletes-record-leaves-others]" => lambda do |store|
              store.set(a, first)
              store.set(b, second)
              store.delete(a)
              store.get(a).nil? && same.call(store.get(b), second)
            end,
            "[contract:auth-request-storage/set-get-delete/clears-every-record]" => lambda do |store|
              store.set(a, first)
              store.set(b, second)
              store.clear
              store.get(a).nil? && store.get(b).nil?
            end,
            "[contract:auth-request-storage/set-get-delete/leaves-every-progress-record-place]" => lambda do |store|
              store.set(a, first)
              store.set(b, second)
              store.clear(before: now - 600)
              same.call(store.get(a), first)
            end,
            "[contract:auth-request-storage/set-get-delete/removes-record-past-any-lifetime]" => lambda do |store|
              store.set(a, first)
              store.set(b, second)
              store.clear(before: now - 600)
              store.get(b).nil?
            end,
            "[contract:auth-request-storage/take/implemented]" => lambda do |store|
              store.respond_to?(:take)
            end,
            "[contract:auth-request-storage/take/returns-record-removes]" => lambda do |store|
              store.set(a, first)
              same.call(store.take(a), first) && store.get(a).nil? && store.take(a).nil?
            end,
            "[contract:auth-request-storage/take/returns-null-unknown-state]" => lambda do |store|
              store.take(a).nil?
            end,
            "[contract:auth-request-storage/take/hands-record-exactly-n-concurrent]" => lambda do |store|
              store.set(a, first)
              rows = race { store.take(a) }.compact
              rows.size == 1 && same.call(rows.first, first) && store.get(a).nil?
            end,
            "[contract:auth-request-storage/take/hands-each-record-own-taker]" => lambda do |store|
              store.set(a, first)
              store.set(b, second)
              rows = race(count: 2) { |i| store.take(i.zero? ? a : b) }
              same.call(rows.first, first) && same.call(rows.last, second) && store.get(a).nil? && store.get(b).nil?
            end
          }
          if open_handle
            name = "[contract:auth-request-storage/independent-handles/keeps-record-after-writer-closes]"
            checks[name] = lambda do |store|
              open_handle.call(store) { |writer| writer.set(a, first) }
              same.call(open_handle.call(store) { |reader| reader.get(a) }, first)
            end
            checks["[contract:auth-request-storage/independent-handles/hands-record-exactly-n-handles]"] = lambda do |store|
              open_handle.call(store) { |writer| writer.set(a, first) }
              rows = race { open_handle.call(store) { |reader| reader.take(a) } }.compact
              rows.size == 1 && same.call(rows.first, first) && open_handle.call(store) { |reader| reader.get(a) }.nil?
            end
          end
          checked_cases(checks, &)
        end
      end
    end
  end
end
