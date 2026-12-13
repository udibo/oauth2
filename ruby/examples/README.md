# Ruby application examples

Run these from the Ruby directory after installing the development bundle.
All three use the same notes resource. The first two are Rack components
you can embed in an application. The third starts a local Rails router,
mounts both components and adds sign-in.

1. [Protect an API](api-service/README.md)
2. [Use an external issuer](app-with-external-auth/README.md)
3. [Handle sign-in in Rails](app-with-own-auth/README.md)

Run `bundle exec ruby examples/test.rb` for the three request flows.
`bash scripts/consumer.sh` builds the gems and repeats them in a temporary
directory. To exercise the browser, install the locked TypeScript dependencies
and run the following command from the TypeScript directory with Chrome
installed.

```sh
CHROME_BIN=$(command -v google-chrome) node --input-type=module < ../ruby/examples/browser.mjs
```
