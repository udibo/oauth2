# Extension points

Ruby services are duck typed. The gems include RBS signatures for editors
and type checking. Instantiate the services once per process and inject
the same clock into components that compare timestamps.

| Boundary | What the application supplies |
| --- | --- |
| Protected endpoint | A reader with `get_token` that validates tokens for this API |
| Direct client | A synchronous transport with timeout and body limits, plus storage for pending authorizations |
| Authorization server | Client and user services, enabled grant stores, policy, generator and login decisions |
| Browser backend | A session store, trusted upstream and optional user resolver |
| Identity | Account repository, delivery callback and shared security state |

## Constrain a grant

Return a policy decision after the server validates the requested scope.
A replacement scope must be a subset. Reject the whole grant if the
application cannot safely honor it.

```ruby
require "udibo/oauth2"

class NotesPolicy < Udibo::OAuth2::TokenPolicy
  def accepted_scope(client:, user: nil, scope: nil)
    return :reject if !user && scope&.include?("notes:write")
    super
  end
end
policy = NotesPolicy.new
decision = policy.accepted_scope(client: Data.define(:id).new("worker"),
                                 scope: Udibo::OAuth2::Scope.parse("notes:write"))
raise unless decision == :reject
```

Keep token generation separate from persistence. Prepare signatures and
all other fallible work before committing an exchange. Store digest-backed
records and use conditional operations for rotation, replay and revocation.
Use [the contract kit](guides/testing.md) to verify implementation details.

## Error handling

A local OAuth error carries its protocol code. The outermost exception
controls the response. Do not unwrap a cause to make its details public.
The library marks errors from its own client as upstream. Log a correlation
identifier and the failure category without including credentials or
unfiltered provider payloads.

## Rack access logs

Wrap the application with `Udibo::OAuth2::Rack::RequestLogger` and pass
your Logger as `logger:`. It keeps paths and query names, including repeats,
and drops values, headers and bodies. Keep secrets out of paths and parameter
names. Turn off unrestricted access logs at the server and reverse proxy too.
Nested calls through the same middleware in one fiber share a summary.
