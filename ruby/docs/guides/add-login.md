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
