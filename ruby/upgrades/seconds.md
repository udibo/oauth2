# Label durations in seconds and reject legacy options

Use `timeout_seconds:` in place of `timeout:` for direct and BFF clients, and
`access_token_lifetime_seconds:` in place of `access_token_lifetime:` on
TokenPolicy. Change `AuthorizationCodeService.new(lifetime: 300)` to
`AuthorizationCodeService.new(lifetime_seconds: 300)`. The old keyword
raises `ArgumentError`. Keep the numeric values. Run `ruby codemods/seconds.rb source.rb
> proposed.rb` from ruby/ and inspect the diff. Check dynamic keywords, device
store methods, clock skew, cache options and custom adapters by hand. Keep
wire and persistence keys unchanged.
