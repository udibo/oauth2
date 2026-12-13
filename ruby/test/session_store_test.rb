# frozen_string_literal: true

require_relative "test_helper"

class SessionStoreTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Kit = OAuth::Testing::Contracts
  Kit.minitest(self, Kit.session_store { |age| OAuth::MemorySessionStore.new(max_age: age) })

  def test_session_options
    assert_raises(ArgumentError) { OAuth::MemorySessionStore.new(limit: 0) }
    assert_raises(ArgumentError) do
      OAuth::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web",
                     cookie_secret: OAuth::Secret.new("x" * 32), session_store: OAuth::MemorySessionStore.new)
    end
  end

  def test_snapshots_and_fiber_ownership
    store = OAuth::MemorySessionStore.new(limit: 1)
    names = [+"original"]
    row = { created_at: OAuth::Clock.new.now, user: { "names" => names }, tokens: {} }
    old = store.create(row)
    key = store.create(row)
    names.first.clear

    assert_nil store.read(old)
    assert_equal ["original"], store.read(key).dig(:user, "names")
    store.with_refresh_lock(key) do |lease|
      assert_raises(OAuth::Error) { Fiber.new { lease.update(row) }.resume }
    end
  end
end
