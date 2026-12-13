# Protect the notes API

[NotesApi](app.rb) requires a bearer token with the `notes:read` scope on
`GET /notes`. Pass the API's own trusted token reader when constructing the
handler. The example checks the token and its scope before building a private
response. A real notes repository should also restrict the query to the
authenticated subject and its authorized records.

Run `bundle exec ruby examples/test.rb -n test_read_scope` from the Ruby
directory. The test sends an anonymous request, a token for a different
scope and a token with read permission.
