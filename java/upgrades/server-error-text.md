# Keep server error text private

`OAuth2Exception.Builder.expose(true)` no longer has an effect on an error with
status 500 or above: the client gets the default text for the status, and
`message()` keeps yours for logs.
