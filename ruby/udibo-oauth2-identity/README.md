# Udibo OAuth2 Identity

Add password login, MFA, passkeys, mail flows and external sign-in to application-owned account records. Supply a repository and keep rate-limit state across requests.

Ruby 3.4 or later is required. Keep all Udibo OAuth2 gems on the same version.

## Check a password length rule

In a new directory, run `bundle init` and
`bundle add udibo-oauth2-identity --version "~> 0.1.0"`.
Save this as `policy.rb` and run `bundle exec ruby policy.rb`.

```ruby
require "udibo/oauth2/identity"

policy = Udibo::OAuth2::Identity::PasswordPolicy.new(min_length: 15)
short = Udibo::OAuth2::Secret.new("a" * 14)
boundary = Udibo::OAuth2::Secret.new("a" * 13 + "\u{1F512}")

raise if policy.check(short).fetch(:ok)
raise unless policy.check(boundary).fetch(:ok)
puts "Length checks passed"
```

Both inputs contain 14 Unicode code points. The lock symbol counts as
two UTF-16 code units, so only the second input reaches 15. Expect
`Length checks passed`. These test strings illustrate length alone.
Keep real passwords out of logs and validator messages.

[Connect password login to your accounts](https://www.udibo.com/docs/oauth2/ruby/guides/add-login)
or [add MFA](https://www.udibo.com/docs/oauth2/ruby/guides/add-mfa).

[Compare who runs the issuer](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).
