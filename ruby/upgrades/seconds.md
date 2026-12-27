# Label durations in seconds and reject legacy options

Keep numeric values unchanged. Use Ruby 3.4 or later with Prism. From
`ruby/`, run `ruby codemods/seconds.rb source.rb > proposed.rb` on a copy
and inspect the diff. The rewrite handles literal keywords on fully
qualified constructors. Check aliases, dynamic options, custom adapters
and these names by hand.

| Where | Append `_seconds` to these names |
| --- | --- |
| Direct and BFF clients, remote readers | `timeout` |
| Token policy | `access_token_lifetime`, `refresh_token_lifetime`, `refresh_token_max_lifetime` |
| Resource server and JWKS reader | `clock_skew` |
| JWKS reader | `cache_max_age`, `max_stale`, `min_fetch_interval` |
| JWT generator and authorization code service | `lifetime` |
| Device service and its custom implementations | `lifetime`, `interval` |

Change `Udibo::OAuth2::AuthorizationCodeService.new(lifetime: 300)` to
`Udibo::OAuth2::AuthorizationCodeService.new(lifetime_seconds: 300)`.
The old keyword raises `ArgumentError`.

Replace `timeout: 10` with `timeout_seconds: 10` when creating
a client. The transport's `call` still accepts `timeout:`. Keep the device
record's `interval`, the `update_last_polled(interval:)` keyword and wire
and persistence keys unchanged.
