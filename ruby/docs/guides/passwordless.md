# Sign in with a code or link

The delivery callback receives a wrapped credential. Pass it to a trusted
mail sender. Keep the HTTP response identical whether or not the address
exists. This test captures delivery in memory and completes one sign-in.

With Ruby 3.4 or later and Bundler, run `bundle init` in an empty
directory, then `bundle add udibo-oauth2-identity`.
Save this example as `mail.rb` and run `bundle exec ruby mail.rb`. It
exits silently when the service accepts the code. Append the link example
to the same file to reuse the test mailbox.

```ruby
require "udibo/oauth2/identity"

directory = Object.new
def directory.find_by_email(address)
  Data.define(:id).new("person") if address == "alex@example.org"
end
def directory.email_of(id)
  "alex@example.org" if id == "person"
end
sent = []
identity = Udibo::OAuth2::Identity
mail = identity::MailService.new(
  users: directory, otp: identity::MemoryOtpStore.new,
  delivery: ->(message) { sent << message }
)
mail.request_sign_in_code("alex@example.org")
result = mail.verify_sign_in_code(email: "alex@example.org", code: sent.fetch(0).fetch(:code))
raise unless result.fetch(:status) == "success"
```

Keep the OTP store and the per-address limiter alive across requests.
Accept a code only once. Complete any required second factor before
starting the application session.

If this sign-in started with an authorization request, [return to the pending browser flow](host-an-authorization-server.md#enable-the-browser-flow).
The code verifies access to the mailbox. Ask separately which scopes the
person wants to grant the client.

For links, call `request_sign_in_link` with a browser binding, keep the
nonce in the initiating session and set `require_binding: true` on
`consume_sign_in_link`. Let the person confirm before consuming the link
so a mail scanner cannot spend it. Do not put tokens into analytics,
request logs or third-party page resources.

Use the same service and delivery callback from the code example above.
Store the nonce server-side and send the wrapped URL only through the mail
adapter. The URL contains the credential.

Append this block to `mail.rb` and run `bundle exec ruby mail.rb` again.

```ruby
pair = identity.create_sign_in_link_binding
mail.request_sign_in_link("alex@example.org", binding: pair.fetch(:binding))
message = sent.last
link = identity.sign_in_url("https://app.example", message.fetch(:token))
raise unless link.is_a?(Udibo::OAuth2::Secret)
```
