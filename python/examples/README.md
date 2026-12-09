# Python examples

Three runnable apps, one per common shape, built with FastAPI. Each has its
own README, and tests that run with the rest of the suite (`uv run pytest`
from `python/`).

| Example                                                      | Shape                                                                       |
| ------------------------------------------------------------ | --------------------------------------------------------------------------- |
| [`api-service`](api-service/README.md)                       | An API that accepts bearer tokens from an outside identity provider.        |
| [`app-with-external-auth`](app-with-external-auth/README.md) | A web app with a BFF that signs users in at an outside identity provider.   |
| [`app-with-own-auth`](app-with-own-auth/README.md)           | A web app that is its own identity provider.                                |

The first two point at the development identity provider in the CLI, set up
by [`idp.json`](idp.json). Start it from `python/` in its own terminal:

```sh
uv run udibo-oauth2 idp dev --config examples/idp.json
```

It listens on `http://127.0.0.1:9000`, with the user `alice@example.com`
(password `password`) and two clients: `web-app` for the browser app and
`api-service` for the API. Use `127.0.0.1` rather than `localhost`: the
examples allow plain HTTP only on a literal loopback address.
