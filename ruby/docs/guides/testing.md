# Test an application and its stores

Run integration tests with `udibo-oauth2-testing`. Use a fresh fixture
per test and advance a manual clock for expiry checks. The in-process
authorization server can serve as a DirectClient transport. The
[Use Udibo example](use-udibo.md) exercises a hosted-service integration
without an account.

For a remote MCP server, [test the OAuth checks through Rack](protect-an-api.md#check-an-mcp-route-with-oauth-in-ruby).
Use a token for the origin alone and one for the full resource URL.
Only the latter should reach the handler with the required scope.

Use the [client credentials test](host-an-authorization-server.md#test-a-client-credentials-grant-in-ruby)
to check a refused scope and inspect the granted token in memory.
For a real browser redirect, [run the local identity provider](run-a-local-identity-provider.md)
on loopback. It grants consent automatically. To check both outcomes,
[test consent through the Rails router](rails.md#test-the-oauth-authorization-endpoint-in-rails).

## Verify a user service backed by Active Record

This example runs the shared user-service cases against a private SQLite
database. It needs Active Record, SQLite and the identity and testing gems.
Only the repository handles raw digest bytes. Disable SQL bind logging
for credentials. In a real application use your existing connection pool,
migrations, identifier normalization and rate limits.

In an empty folder run `bundle init` and `bundle add activerecord sqlite3 udibo-oauth2-identity udibo-oauth2-testing`.
Save this as `store.rb` and run `bundle exec ruby store.rb`.

```ruby
require "active_record"
require "sqlite3"
require "udibo/oauth2/testing"
require "udibo/oauth2/identity"

class GuideDatabase < ActiveRecord::Base
  self.abstract_class = true
  establish_connection(adapter: "sqlite3", database: ":memory:")
end
GuideDatabase.connection.create_table(:guide_people, id: :string) do |t|
  t.string :login, null: false, index: { unique: true }
  t.string :salt, null: false
  t.integer :iterations, null: false
  t.binary :password_digest, null: false
end

class GuidePerson < GuideDatabase
  self.table_name = "guide_people"
end

class GuideUsers
  User = Data.define(:id)
  def initialize
    @hasher = Udibo::OAuth2::Identity::PasswordHasher.new
    @fallback = @hasher.create(Udibo::OAuth2::Secret.new(SecureRandom.hex(32)))
  end

  def get(id)
    User.new(id) if GuidePerson.exists?(id: id)
  end

  def get_authenticated(login, presented)
    row = GuidePerson.find_by(login: login)
    credential = if row
      Udibo::OAuth2::Identity::PasswordCredential.new(
        salt: row.salt, iterations: row.iterations,
        digest: Udibo::OAuth2::Secret.new(row.password_digest)
      )
    else
      @fallback
    end
    match = @hasher.verify?(Udibo::OAuth2::Secret.new(presented), credential)
    User.new(row.id) if row && match && !presented.empty?
  end
end

# These are the disposable fixtures named by the shared contract.
hash = Udibo::OAuth2::Identity::PasswordHasher.new.create(Udibo::OAuth2::Secret.new("pass"))
cases = Udibo::OAuth2::Testing::Contracts.user_service do
  GuidePerson.delete_all
  GuidePerson.create!(id: "owner", login: "login", salt: hash.salt,
                      iterations: hash.iterations, password_digest: hash.digest.expose)
  GuideUsers.new
end
cases.each { |id, run| raise id unless run.call }
GuideDatabase.connection_pool.disconnect!
```

The factory recreates the rows before each case. In Minitest register
the cases with `Contracts.minitest(self, cases)` inside the test class.
In RSpec use `Contracts.rspec(self, cases)` inside a describe block.
Keep the database connection open until the framework finishes.

## Test atomic writes

For a token store, run the exchange and rotation contracts as well as
the reader tests. Use independent database connections and a test database
that supports your production transaction semantics. Verify that only one
concurrent caller can commit, a refused attempt cannot overwrite a winner
and a failed operation rolls back. A passing memory-store run says nothing
about the isolation level of a database driver.
