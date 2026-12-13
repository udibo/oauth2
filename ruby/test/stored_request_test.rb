# frozen_string_literal: true

require_relative "test_helper"
require "sqlite3"
require "tmpdir"

class StoredRequestTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Record = OAuth::AuthRequestRecord

  # Disk-backed fixture with synthetic data only. Independent connections
  # coordinate redemption via a single DELETE RETURNING statement.
  class Handle
    def initialize(db)
      @db = db
      @lock = Mutex.new
      @db.busy_timeout = 5000
    end

    def set(state, row)
      values = [digest(state), JSON.generate(Record.stored(row)), row.fetch(:created_at).to_i]
      @db.execute("INSERT OR REPLACE INTO pending VALUES (?, ?, ?)", values)
    end

    def delete(state)
      @db.execute("DELETE FROM pending WHERE id = ?", [digest(state)])
    end

    def get(state)
      read("SELECT data FROM pending WHERE id = ?", state)
    end

    def take(state)
      read("DELETE FROM pending WHERE id = ? RETURNING data", state)
    end

    def clear(before: nil)
      return @db.execute("DELETE FROM pending") unless before

      @db.execute("DELETE FROM pending WHERE created < ?", [before.to_i])
    end

    private

    def read(sql, state)
      row = @lock.synchronize { @db.get_first_value(sql, [digest(state)]) }
      Record.restore(JSON.parse(row)) if row
    end

    def digest(state)
      OpenSSL::Digest::SHA256.hexdigest(state.expose)
    end
  end

  def test_independent_sqlite_handles
    Dir.mktmpdir do |directory|
      path = File.join(directory, "requests.sqlite")
      connect = lambda do |_, &block|
        db = SQLite3::Database.new(path)
        block.call(Handle.new(db))
      ensure
        db&.close
      end
      SQLite3::Database.new(path) do |db|
        db.execute("CREATE TABLE pending (id TEXT PRIMARY KEY, data TEXT, created INTEGER)")
        contracts = OAuth::Testing::Contracts.auth_request_storage(open_handle: connect) { Handle.new(db) }
        contracts.each_value do |check|
          db.execute("DELETE FROM pending")

          assert check.call
        end
      end
    end
  end

  def test_corrupt_driver_rows
    row = { "code_verifier" => "example", "created_at" => "2026-12-13T00:00:00Z" }
    assert_raises(ArgumentError) { Record.restore(row.merge("code_verifier" => "[REDACTED]")) }
    assert_raises(ArgumentError) { Record.restore(row.merge("replaces_session" => "")) }
    assert_raises(ArgumentError) { Record.restore(row.merge("nonce" => 1)) }
    assert_raises(ArgumentError) { Record.restore(row.merge("unexpected" => 1)) }
    assert_raises(ArgumentError) { Record.restore(row.merge("scope_forwarded" => "true")) }
    assert_raises(OAuth::Error) { Record.restore(row.merge("max_age" => "0")) }
  end
end
