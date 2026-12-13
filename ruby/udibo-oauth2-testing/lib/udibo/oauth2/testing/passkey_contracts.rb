# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # Application adapter checks for WebAuthn ceremony and credential storage.
      module Contracts
        # Exercise atomic consumption with a fresh ceremony store for each case.
        # @example
        #   Udibo::OAuth2::Testing::Contracts.passkey_challenge_store do
        #     Udibo::OAuth2::Identity::MemoryPasskeyChallengeStore.new
        #   end
        def self.passkey_challenge_store(&)
          handle = Secret.new("test ceremony")
          row = { challenge: "value", rp_id: "example.org", ceremony: "registration", user_id: "a", expires_at_ms: 100 }
          # @type var checks: Hash[String, ^(untyped) -> bool]
          checks = {
            "[contract:passkey-challenge-store/returns-stored-challenge-once]" => lambda do |store|
              store.put(handle, row)
              store.take(handle) == row && store.take(handle).nil?
            end,
            "[contract:passkey-challenge-store/returns-undefined-unknown-ceremony]" => lambda do |store|
              store.take(handle).nil?
            end,
            "[contract:passkey-challenge-store/hands-challenge-exactly-several-concurrent]" => lambda do |store|
              store.put(handle, row)
              race { store.take(handle) }.compact == [row]
            end
          }
          checked_cases(checks, &)
        end

        # Exercise credential uniqueness, ownership, storage and atomic counter changes.
        # @example
        #   Udibo::OAuth2::Testing::Contracts.passkey_store { Udibo::OAuth2::Identity::MemoryPasskeyStore.new }
        def self.passkey_store(&)
          row = { user_id: "a", rp_id: "example.org", credential_id: "key", name: "Phone", sign_count: 2,
                  public_key: "binary".b, multi_device: true, backed_up: false, transports: ["internal"].freeze,
                  aaguid: "00000000-0000-0000-0000-000000000000", created_at_ms: 12, last_used_at_ms: nil }.freeze
          add = ->(store) { store.add(row, limit: 5) }
          use = ->(store) { store.record_use("key", previous: 2, sign_count: 3, backed_up: true, used_at_ms: 30) }
          # @type var checks: Hash[String, ^(untyped) -> bool]
          checks = {
            "[contract:passkey-store/stores-returns-passkey-fields-intact]" => lambda do |store|
              add.call(store) == :added && store.find("key") == row
            end,
            "[contract:passkey-store/stores-post-quantum-sized-public]" => lambda do |store|
              large = row.merge(public_key: SecureRandom.random_bytes(2592))
              store.add(large, limit: 5) == :added && store.find("key") == large
            end,
            "[contract:passkey-store/lists-users-passkeys-oldest-first]" => lambda do |store|
              older = row.merge(credential_id: "old", created_at_ms: 10)
              add.call(store)
              store.add(older, limit: 5)
              store.add(row.merge(credential_id: "other", rp_id: "other.org"), limit: 5)
              store.add(row.merge(credential_id: "second", user_id: "b"), limit: 5)
              store.list("a", rp_id: "example.org") == [older, row]
            end,
            "[contract:passkey-store/refuses-credential-id-already-registered]" => lambda do |store|
              add.call(store)
              add.call(store) == :duplicate && store.find("key") == row
            end,
            "[contract:passkey-store/treats-credential-id-unique-across]" => lambda do |store|
              add.call(store)
              store.add(row.merge(user_id: "b", rp_id: "other.org"), limit: 5) == :duplicate
            end,
            "[contract:passkey-store/refuses-record-use-removed-passkey]" => lambda do |store|
              add.call(store)
              store.remove("a", "key")
              !use.call(store) && store.find("key").nil?
            end,
            "[contract:passkey-store/refuses-passkey-over-per-user]" => lambda do |store|
              add.call(store)
              store.add(row.merge(credential_id: "two"), limit: 1) == :limit_reached && store.list("a") == [row]
            end,
            "[contract:passkey-store/holds-per-user-limit-under]" => lambda do |store|
              results = race { |index| store.add(row.merge(credential_id: index.to_s), limit: 2) }
              results.tally == { added: 2, limit_reached: 6 } && store.list("a").size == 2
            end,
            "[contract:passkey-store/adds-passkey-same-credential-races]" => lambda do |store|
              race { add.call(store) }.tally == { added: 1, duplicate: 7 }
            end,
            "[contract:passkey-store/records-use-only-sign-count]" => lambda do |store|
              add.call(store)
              expected = row.merge(sign_count: 3, backed_up: true, last_used_at_ms: 30)
              use.call(store) && !use.call(store) && store.find("key") == expected
            end,
            "[contract:passkey-store/lets-several-concurrent-uses-same]" => lambda do |store|
              add.call(store)
              race { use.call(store) }.count(true) == 1 && store.find("key")[:sign_count] == 3
            end,
            "[contract:passkey-store/renames-removes-only-owners-passkey]" => lambda do |store|
              add.call(store)
              !store.rename("b", "key", "wrong") && !store.remove("b", "key") && store.find("key") == row &&
                store.rename("a", "key", "Tablet") && store.find("key")[:name] == "Tablet" &&
                store.remove("a", "key") && store.find("key").nil?
            end
          }
          checked_cases(checks, &)
        end
      end
    end
  end
end
