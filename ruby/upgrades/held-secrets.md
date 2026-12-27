# Keep provider session identifiers wrapped

Use `Udibo::OAuth2::Secret.new(value)` when placing a provider session
identifier in a session row's `:sid`. If the browser profile repeats the
same value in `"sid"`, the in-memory snapshot protects that copy too.
Use `SessionRecord.stored` and `SessionRecord.restore` to round-trip the
existing JSON. Leave the verified lookup argument to `logout(sub:, sid:)`
as a string. Custom stores can call `SessionRecord.matches_logout?` to
match the row. Test sign-in, refresh and back-channel logout together.
