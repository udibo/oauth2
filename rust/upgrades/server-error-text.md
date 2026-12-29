# Keep server error text private

`with_expose(true)` no longer has an effect on an OAuth error with status 500 or above: the
client gets the default text for the status, and the message stays in your
logs. Where you wrote a sentence for the client, pass it as `with_exposed_description` instead.
