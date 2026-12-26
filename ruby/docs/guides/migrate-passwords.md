# Migrate password hashes on successful sign-in

The identity service writes PBKDF2 credentials by default. Preserve the old
encoded hash until the user proves knowledge of their password. Select the
verifier from trusted import metadata. For bcrypt or Argon2 install the
optional `bcrypt` or `argon2` gem in the application bundle.

In an empty folder run `bundle init` and `bundle add udibo-oauth2-identity bcrypt`.
Save this as `migration.rb` and run `bundle exec ruby migration.rb`.

```ruby
require "bcrypt"
require "udibo/oauth2/identity"

password = Udibo::OAuth2::Secret.new(SecureRandom.hex(20))
imported = Udibo::OAuth2::Secret.new(BCrypt::Password.create(password.expose).to_s)
verifier = Udibo::OAuth2::Identity::LegacyVerifier.new(:bcrypt, max_concurrent: 2)
raise unless verifier.matches?(password, imported)
```

Register the verifier in the service's `legacy_verifiers` hash. Implement
`get_legacy_credential` and `replace_credential` in your repository.
Compare the expected native and legacy values in the same transaction
that writes the replacement and removes the import. A concurrent reset
must win over a stale upgrade.

Adapt the [Active Record user service test](testing.md#verify-a-user-service-backed-by-active-record)
to check that the same account can sign in with the import removed.
Try a wrong password too. It must leave the new credential unchanged.

Limit concurrent expensive checks and monitor the count of remaining
imports. A capacity failure means the password was not checked. Do not
count it as a wrong password. Require a reset for unsupported formats,
then remove the legacy dependency when migration is complete.

Use the hash key as the verifier id in upgrade events. The service checks
`recognizes?(stored)` in insertion order and calls `matches?(password, stored)`
only on the first matching adapter. A rejection ends the attempt. A busy
adapter can raise `Udibo::OAuth2::Identity::PasswordNotChecked` to release
the reserved lockout attempt.
