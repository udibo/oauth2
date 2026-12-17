# Udibo OAuth2 for Ruby

Protect an API, sign users in with OpenID Connect or issue tokens for your
own application. Ruby 3.4 and later are supported. Install with
`bundle add udibo-oauth2` from [RubyGems](https://rubygems.org/gems/udibo-oauth2).

1. [Protect an API](docs/guides/protect-an-api.md) with a resource server.
   Keep the token reader in your application and require a scope per action.
2. [Add sign-in](docs/guides/add-sign-in.md) with a backend that keeps access
   tokens off the browser. If you want managed accounts, [use Udibo](docs/guides/use-udibo.md).
3. [Host an authorization server](docs/guides/host-an-authorization-server.md)
   with application-owned users, clients and atomic token storage.

From this directory run `bundle install`, then `bundle exec ruby examples/test.rb`
for the three application flows. The [quickstart](docs/quickstart.md)
runs offline. See the [guide index](docs/index.md), [Rails example](examples/app-with-own-auth/README.md),
[stability policy](docs/stability.md) and [implementation tracker](https://github.com/udibo/oauth2/issues/711).
