# Sign in to a local Rails application

[NotesApp](app.rb) mounts a Rails route set with a browser backend,
an authorization server and a protected notes API. This disposable
example has one account and one client. It generates a signing key at
startup, hashes the password in memory and loses all state on exit.

From the Ruby directory, run these Bash commands. The password prompt
keeps the example password out of shell history.

```sh
read -rs -p 'Local example password: ' NOTES_PASSWORD
NOTES_PASSWORD="$NOTES_PASSWORD" bundle exec ruby examples/app-with-own-auth/run.rb
unset NOTES_PASSWORD
```

Open the printed loopback URL. Choose **Sign in**, enter `alex` and the
password you chose, then approve reading notes. The form requires a
one-use value bound to an HttpOnly cookie. The login service verifies
the password before the authorization server issues a code. The backend
exchanges that code with PKCE. Sign out to discard the session.

The development listener uses HTTP only on loopback. For a deployed app,
use HTTPS, durable stores, managed signing keys and an account recovery
policy. The testing gem's memory services are for disposable fixtures.

Run `bundle exec ruby examples/test.rb -n test_rails` for the Rack flow,
including refusal of a second approval with the same form.
