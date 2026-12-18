# Udibo OAuth2 Testing

Run store contracts in Minitest or RSpec, control time and simulate sign-in. Memory stores and FakeTenant are disposable application test fixtures.

Ruby 3.4 or later is required. Keep all Udibo OAuth2 gems on the same version.

## Test a one-minute expiry without sleeping

In a new directory, run `bundle init` and
`bundle add udibo-oauth2-testing --version "~> 0.1.0"`.
Save this as `expiry.rb` and run `bundle exec ruby expiry.rb`.

```ruby
require "udibo/oauth2/testing"

clock = Udibo::OAuth2::Testing::ManualClock.new(now: Time.at(0))
expires_at = clock.now + 60
clock.advance(milliseconds: 59_999)
raise unless clock.now < expires_at
clock.advance(milliseconds: 1)
raise unless clock.now == expires_at
puts "Reached expiry"
```

Expect `Reached expiry`. The clock takes milliseconds while Ruby adds
seconds to a `Time`. Pass this clock to the code under test and check
that it rejects a token at the deadline. Reading `Time.now` directly
would bypass your test clock.

[Run the Ruby store contracts](https://www.udibo.com/docs/oauth2/ruby/guides/testing).

[Compare who runs the issuer](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).
