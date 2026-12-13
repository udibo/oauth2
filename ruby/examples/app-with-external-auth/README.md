# Sign in through an external issuer

[ExternalApp](app.rb) is a Rack app. Register the public origin followed
by `/auth/callback` with your issuer. Supply the origin, issuer, client id,
wrapped secret and trusted API upstream at startup. The app uses discovery
and requests `openid offline_access notes:read`. It keeps the credentials
in the backend. The browser uses an HttpOnly cookie and sends the
`X-CSRF` header on session, API and logout requests.

The JavaScript reads `/api/notes` only after the session is authenticated.
The backend strips the `/api` prefix and sends the token to the configured
upstream. Use HTTPS in deployment and keep the upstream fixed.

Run `bundle exec ruby examples/test.rb -n test_external` from the Ruby
directory. The example test supplies a separate in-memory issuer and API
so it can run offline.
