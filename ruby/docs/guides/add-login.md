# Add password login

The identity service accepts an application repository. Store a stable
string id independently of the username. Keep the derived credential
separate from profile data. The following single-account fixture demonstrates
the methods exercised during a first sign-up and a later sign-in.

With Ruby 3.4 or later and Bundler, run `bundle init` in an empty
directory, then `bundle add udibo-oauth2-identity --version "~> 0.2.0"`.
Save the first example as `login.rb` and run `bundle exec ruby login.rb`.
It exits silently when the same account signs up and signs in.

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

## Mount account forms

Mount the Rack application at its configured paths behind a fixed public
origin. The two password reset POST routes work with a mail service.
Pass your delivery callable when constructing it. This example discards
messages and only checks the route configuration.

```ruby
require "udibo/oauth2/identity"

identity = Udibo::OAuth2::Identity
service = identity::MailService.new(users: Object.new, delivery: ->(_message) {})
routes = identity::Routes.new(service, max_body_bytes: 65_536)
app = routes.rack(origin: "https://app.example")
raise unless app.respond_to?(:call)
```

To enable sign-up and sign-in, pass an `on_authenticated:` callable
that takes the request, account and action symbol. Have it complete
any remaining factors before issuing a session and return an
`Udibo::OAuth2::Response`. Enable email verification separately with
`session_user_id:`, a callable that reads the signed-in id from the
request. Allowlist profile fields before saving them. JSON profile keys
stay strings. Send the identifier, email, password and token as strings.
