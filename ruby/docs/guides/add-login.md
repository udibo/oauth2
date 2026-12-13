# Add password login

The identity service accepts an application repository. Store a stable
string id independently of the username. Keep the derived credential
separate from profile data. The following single-account fixture demonstrates
the methods exercised during a first sign-up and a later sign-in.

```ruby
require "udibo/oauth2/identity"

class ExampleAccount
  Person = Data.define(:id, :name)
  def create(profile, credential)
    raise if @person
    @credential = credential
    @person = Person.new(SecureRandom.uuid, profile.fetch(:name))
  end
  def find_by_identifier(name)
    @person if @person&.name == name
  end
  def get_credential(id)
    @credential if @person&.id == id
  end
end

identity = Udibo::OAuth2::Identity
service = identity::Service.new(users: ExampleAccount.new, lockout: identity::Lockout.new)
password = Udibo::OAuth2::Secret.new(SecureRandom.hex(20))
person = service.sign_up(profile: { name: "alex" }, password: password)
raise unless service.sign_in(identifier: "alex", password: password)&.id == person.id
```

Keep the service and limiter alive across requests. In production, enforce
uniqueness in the database and share lockout and rate-limit state across
workers. Return the same public refusal for unknown users and incorrect
passwords. Rotate the application session after all required factors
succeed. See [Add MFA](add-mfa.md) and [Migrate passwords](migrate-passwords.md).

## Validate new passwords

Supply a password policy when creating the service. The policy applies
at sign-up and password reset. Keep validators independent of sign-in
so a later policy change cannot lock out an existing account.

```ruby
require "udibo/oauth2/identity"

policy = Udibo::OAuth2::Identity::PasswordPolicy.new(min_length: 12)
result = policy.check(Udibo::OAuth2::Secret.new("example"))
raise if result.fetch(:ok)
```

An optional `BreachedPasswordValidator` sends a five-character digest
prefix to the configured HTTPS range service. Check the provider's privacy
terms before enabling it. Pass the validator in `validators: [validator]`.
Set `fail_open: false` to refuse the change if the provider is unavailable.
Never include a password in a validation message or event.

A CAPTCHA provider implements `verify(token, context)` and returns a hash
with a boolean `:success` and optional numeric `:score`. Pass the wrapped
response to `Udibo::OAuth2::Identity.verify_captcha` and check the returned
`:decision` before starting the account operation.
