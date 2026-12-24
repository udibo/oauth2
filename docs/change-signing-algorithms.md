# Change signing algorithms and token formats

> **Every language.** This page applies to the TypeScript and Rust
> implementations alike. It names things the TypeScript way: types keep the
> same names in Rust, methods and options use the same words in snake_case
> (`replaceCredential` is `replace_credential`), an option TypeScript takes in
> milliseconds (`maxAgeMs`) takes a `Duration` in Rust, and a contract suite
> `runXContractTests` is the macro `run_x_contract_tests!`.
> [`rust/EXPORTS.md`](../rust/EXPORTS.md) maps every TypeScript export to its
> Rust path. Where the languages differ, the page says so.

This guide is for operators of an authorization server built on this package
and of the APIs that accept its tokens. It shows how to add a post-quantum
ML-DSA signing key, move clients to it one at a time, make it the default and
retire the old key, and how to move a client between JWT and opaque access
tokens. Each step keeps every token already issued valid until it expires, so
nothing needs downtime or a forced sign-in.

## Why plan for a change of algorithm

ES256 and RS256, the algorithms most OpenID Connect deployments sign with, are
elliptic-curve and RSA signatures. A large enough quantum computer would let
someone forge them. Public guidance asks services to plan the move now:

- NSA's [Commercial National Security Algorithm Suite 2.0](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/)
  names ML-DSA-87 as the signature algorithm for national security systems and
  sets dates by which web servers and cloud services must prefer, and then use
  only, its algorithms.
- On 2 December 2026, Amazon, Anthropic, Apple, Cloudflare, Google, Meta,
  Microsoft, OpenAI and Oracle published a
  [joint statement](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography)
  supporting the U.S. government's guidance to move to NIST's post-quantum
  standards as soon as possible.

The standards this package implements are final: ML-DSA is
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), and
[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964) registers ML-DSA-44,
ML-DSA-65 and ML-DSA-87 for JOSE with the `AKP` key type.

Nobody can say when the old algorithms stop being safe, so the goal is to make
a change of algorithm a configuration change you can make quickly. The steps
below get you there before you need it.

## Before you start

- **Runtime.** ML-DSA needs a runtime whose Web Crypto implements it, such as
  Node.js 24.7 or later. That applies to the authorization server that signs
  and to any API that verifies JWTs offline. On an older runtime, generating or
  importing an ML-DSA key fails with an error that says so; ES256 and RS256
  keep working.
- **APIs.** Give each API a
  [`CombinedTokenReader`](../typescript/docs/guides/protect-an-api.md#strategy-3-accept-both-formats-with-combinedtokenreader) (TypeScript; [Rust](../rust/docs/guides/protect-an-api.md)).
  It accepts JWT and opaque access tokens, so moving a client between them
  needs no change to the API. With its JWT reader's `algorithms` left unset,
  it also accepts any algorithm the issuer publishes a key for; if you pin
  `algorithms`, add the ML-DSA level before step 2 below.
- **Key set file.** Keep your signing keys as one `{ "current": [...],
  "previous": [...] }` file in your secret store and load it into a
  `RotatingSigningKeyProvider`, as
  [Signing keys and rotation](production-deployment.md#signing-keys-and-rotation)
  shows. The first current key is the default; each algorithm has at most one
  current key; `previous` keys are published in the JWKS but never sign.

## Choose an ML-DSA level

ML-DSA signatures are much larger than ES256 signatures. Measured with this
package's `checkClientTokenSizes` for the client `orders-api-client` of
`https://auth.example.com`, an access token audience of
`https://orders.example.com`, a user with a name and a verified email address,
and five scopes (your sizes move with your claims; the differences between
algorithms do not):

| Algorithm | ID token    | Access token |
| --------- | ----------- | ------------ |
| ES256     | 566 bytes   | 643 bytes    |
| RS256     | 822 bytes   | 899 bytes    |
| ML-DSA-44 | 3,713 bytes | 3,790 bytes  |
| ML-DSA-65 | 4,898 bytes | 4,975 bytes  |
| ML-DSA-87 | 6,656 bytes | 6,733 bytes  |

The server refuses an ID token over `maxIdTokenBytes` (3,900 bytes by default),
because a browser only guarantees 4 KB per cookie, and an access token over the
generator's `maxTokenBytes` (7,900 bytes by default), because common proxies
cap a header at 8 KB. So:

- **ID tokens:** use ML-DSA-44. Raise `maxIdTokenBytes` for ML-DSA-65 or
  ML-DSA-87 only when every client keeps ID tokens on the server, never in a
  cookie.
- **Access tokens:** any level fits with a typical claim set, so a client can
  take ML-DSA-65 or ML-DSA-87 access tokens with ML-DSA-44 ID tokens. Large
  custom claims with ML-DSA-87 can reach the budget; `checkClientTokenSizes`
  tells you before a user does.
- **Sessions:** a BFF session in an `EncryptedCookieSessionStore` holds
  its tokens in the cookie. When an ML-DSA ID token would not fit, the store
  keeps its claims instead of the token, so ML-DSA-44 ID tokens work; the
  session then signs out without `id_token_hint`. An ML-DSA access token does
  not fit: give such a client opaque access tokens, or use a stateful
  `SessionStore`, whose cookie holds only a session id.

ML-DSA-87 is the level CNSA 2.0 requires, if that applies to you. The default
key also signs the ID tokens of every client without its own
`idTokenSignedResponseAlg`, so make ML-DSA-44 the default (step 3) and set a
higher level per client for access tokens.

## Move to ML-DSA without downtime

### 1. Add an ML-DSA key next to the current one

Generate the key with the `udibo-oauth2` command (`npx udibo-oauth2` from the
npm package, or `cargo install udibo-oauth2-cli`), add it to `current` after
your ES256 key, and deploy:

```sh
udibo-oauth2 oidc keygen --alg ML-DSA-44
```

```json
{
  "current": [
    { "kty": "EC", "alg": "ES256", "kid": "es256-key", "...": "..." },
    { "kty": "AKP", "alg": "ML-DSA-44", "kid": "ml-dsa-key", "...": "..." }
  ],
  "previous": []
}
```

The PHP example uses a fresh ES256 key for a rehearsal. In production load
the existing key and stop the rollout if the linked OpenSSL lacks ML-DSA.

In PHP:

```php
<?php
use Udibo\OAuth2\Crypto\SigningKey;
use Udibo\OAuth2\Server\SigningKeys;
use Udibo\OAuth2\SigningAlgorithm;

// Generate once during provisioning and persist the private keys securely.
$existing = SigningKey::generate(SigningAlgorithm::ES256);
if (PHP_VERSION_ID >= 80400 && OPENSSL_VERSION_NUMBER >= 0x30500000) {
    $next = SigningKey::generate(SigningAlgorithm::MlDsa44);
    $keys = new SigningKeys([$existing, $next]);
    assert(count($keys->publicKeys()) === 2);
}
```

Nothing changes for clients yet: ES256 stays the default. The JWKS now
publishes both public keys, and discovery lists both algorithms in
`id_token_signing_alg_values_supported`.

### 2. Switch clients one at a time

Set the client's `idTokenSignedResponseAlg`, `accessTokenSignedResponseAlg`, or
both, to `"ML-DSA-44"` (see
[Choose each client's access token algorithm and format](../typescript/docs/guides/host-an-authorization-server.md#choose-each-clients-access-token-algorithm-and-format) (TypeScript; [Rust](../rust/docs/guides/host-an-authorization-server.md))).
Tokens issued after the change use ML-DSA; tokens issued before keep verifying
against the ES256 key, which is still published.

Call `checkClientTokenSizes` when you save the setting. It throws when the
provider has no current key for the algorithm or a token would exceed its
budget, so those mistakes fail when you make them, not when a user signs in.
It does not know where the client keeps its session: a BFF client on an
`EncryptedCookieSessionStore` passes the check with ML-DSA access tokens and
then fails at sign-in, because its session cookie would be too large. Give such
a client opaque access tokens, or move it to a stateful `SessionStore`, before
you switch it. Its ID tokens can move to ML-DSA-44 once its sign-in client
verifies them (see [Which verifiers handle ML-DSA](#which-verifiers-handle-ml-dsa)).

Start with a client you control whose verifier you know handles ML-DSA (see
[Which verifiers handle ML-DSA](#which-verifiers-handle-ml-dsa)). A client that
asks for an algorithm the provider has no current key for gets `server_error`
from the token endpoint, so always add the key before you change a client.

### 3. Make ML-DSA the default

Moving the ML-DSA key first in `current` makes it sign the ID tokens and JWT
access tokens of every client without its own setting. Clients that set
`"ES256"` explicitly keep ES256. Before you deploy the reordered key set:

- Check that every client without its own setting can verify ML-DSA, and that
  none of them keeps JWT access tokens in a session cookie (see step 2).
- Run `checkClientTokenSizes` for every client against the reordered key set,
  passing the server's `maxIdTokenBytes` if you have raised it. An ML-DSA-65
  or ML-DSA-87 default fails it for every client that receives ID tokens and
  has no `idTokenSignedResponseAlg` of its own; deploying anyway makes those
  clients' sign-ins fail with `server_error`.

Then deploy. New tokens for those clients are signed with the ML-DSA key.

### 4. Retire the old key

When no client asks for ES256 any more, move the ES256 key from `current` to
the front of `previous` and deploy. It no longer signs, and stays published so
tokens it signed keep verifying. Discovery stops listing ES256.

Keep it in `previous` until every token it signed has expired: your longest
access or ID token lifetime, plus a margin for clock skew, counted from when
the last instance stopped signing with it. Then delete it from `previous` and
deploy again. After that, an ID token the old key signed no longer works as an
`id_token_hint` at sign-out, so a client that sends only the hint loses its
post-logout redirect for sessions that started before the switch. A client that
still asks for ES256 after the key leaves `current` gets `server_error`, so
check client settings before step 4.

Refresh tokens are not signed, so none of this affects them.

### Rotate a key within an algorithm

To replace a key with a new key of the same algorithm, whether on a schedule or
after a suspected leak, use `oidc rotate`. It puts a new key in the old key's
place in `current`, moves the old key to the front of `previous`, and prints
the earliest time you can delete it:

```sh
udibo-oauth2 oidc rotate --keys signing-keys.json --out signing-keys.json \
  --alg ML-DSA-44 --token-lifetime 3600
```

After a suspected leak, delete the old key from `previous` sooner and have
users sign in again: an API that verifies offline keeps accepting tokens the
old key signed for as long as the key is published, and for as long as it
stays in the API's cached copy of the JWKS after that (`JwksTokenReader`
refreshes it every 10 minutes by default, and while those refreshes fail it
keeps the cached copy for up to 24 hours after the last one that succeeded).

## Move a client between JWT and opaque access tokens

When your grants issue access tokens with `jwtTokenGenerator`, set `accessTokenFormat: "opaque"` on a client
to issue it random access tokens that APIs check through introspection. Set it
back to `"jwt"`, or remove it, to return to signed JWTs. Either way, tokens
already issued stay valid until they expire, and an API on
`CombinedTokenReader` accepts both during and after the change. Before you
switch a client to opaque tokens:

- **Audience.** An opaque token carries no audience, and
  `IntrospectionTokenReader` checks none. If one authorization server serves
  several APIs, have each API check the introspected `client_id`, or bind the
  client's tokens to a resource with a `ResourcePolicy` and have
  each API check the introspected `aud`. Without one of these, a token meant
  for one API is accepted by another (see
  [Choose each client's access token algorithm and format](../typescript/docs/guides/host-an-authorization-server.md#choose-each-clients-access-token-algorithm-and-format) (TypeScript; [Rust](../rust/docs/guides/host-an-authorization-server.md))).
- **Claims.** Introspection returns only protocol fields such as `sub`,
  `scope` and `client_id` by default. If your APIs read claims that the
  generator's `userClaims` puts in JWTs, such as roles, return the same claims
  from the server's `introspectionClaims` option first.

### JWT or opaque access tokens

|                       | JWT access tokens                                                                             | Opaque access tokens                                                                    |
| --------------------- | --------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| Checking a token      | The API verifies the signature against the cached JWKS: no call per request.                  | The API calls the introspection endpoint for each request.                              |
| Revocation            | Takes effect when the token expires; keep lifetimes short.                                    | Takes effect at the next introspection call.                                            |
| Size                  | 643 bytes with ES256; 3.8 to 6.7 KB with ML-DSA.                                              | 43 bytes from `jwtTokenGenerator`, with any algorithm.                                  |
| Forged signatures     | A forged signature is accepted while its key is published, so the signature algorithm matters. | Nothing to forge: only the authorization server can say a token is active.            |
| Availability          | APIs that have fetched the JWKS keep working while the authorization server is down.          | APIs depend on the introspection endpoint for every request.                            |
| Claims for the API    | In the token.                                                                                 | In the introspection response, once `introspectionClaims` returns them.                 |

JWTs suit APIs that need low latency or must keep working when the
authorization server is unreachable. Opaque tokens suit APIs that need prompt
revocation, small tokens, or independence from the signing algorithm. With
`CombinedTokenReader` on your APIs, you can change your mind per client. The
introspection reader's opt-in cache (`cacheTtlMs` in TypeScript, in every
language but PHP) trades some of that prompt revocation for fewer introspection
calls: an API reuses an active answer for up to five minutes.

In C#:

```csharp
var previous = SigningKey.Generate(SigningAlgorithm.RS256);
var current = SigningKey.Generate(SigningAlgorithm.ES256);
var signing = new SigningKeys([current], [previous]);
if (signing.PublicKeys.Length != 2) throw new InvalidOperationException();
```

In Ruby:

```ruby
require "udibo/oauth2"

# Rehearse rotation with disposable keys. Publish only the public members.
previous = Udibo::OAuth2::SigningKey.generate(algorithm: "RS256")
current = Udibo::OAuth2::SigningKey.generate(algorithm: "ES256")
jwks = { "keys" => [current, previous].map(&:public_jwk) }
raise unless jwks.fetch("keys").map { |key| key.fetch("kid") }.uniq.size == 2
```

In C# the current and previous keys share a publication snapshot. The previous
key remains available for verification.

For production, load persistent keys from protected storage. Verify that
all consumers support the new algorithm before changing the issuer default.
Ruby signing with ML-DSA requires support from the OpenSSL provider.

## Which verifiers handle ML-DSA

Checked on 4 December 2026:

- **This package.** `JwksTokenReader` and `CombinedTokenReader` verify ML-DSA
  JWTs on Node.js 24.7 or later in TypeScript, and with either crypto backend
  in Rust. Every language's `DirectClient`, and the BFFs built on it, verify
  ES256 and RS256 ID tokens by default, and ML-DSA ones once you name the
  level. The published key must be an `AKP` JWK whose `alg` is the token's.

  | Language   | Setting                                  | Needs                   |
  | ---------- | ---------------------------------------- | ----------------------- |
  | TypeScript | `idTokenAlgorithms`                      | Node.js 24.7            |
  | Rust       | `IdTokenKeySet::with_algorithms`         | either crypto backend   |
  | Go         | `IDTokenAlgorithms`                      | Go 1.27                 |
  | Python     | `id_token_algorithms`                    | OpenSSL 3.5             |
  | Java       | `DirectClient.Builder.idTokenAlgorithms` | JDK 24                  |
  | C#         | `IdTokenAlgorithms`                      | `MLDsa.IsSupported`     |
  | PHP        | `idTokenAlgorithms`                      | PHP 8.4 and OpenSSL 3.5 |
  | Ruby       | `id_token_algorithms`                    | OpenSSL 3.5             |

  Outside TypeScript, naming a level the runtime lacks fails when you build the
  client. TypeScript refuses the ID token instead.

- **[jose](https://github.com/panva/jose) for JavaScript.** Version 6.2.19
  verifies this package's ML-DSA tokens against its JWKS, and this package
  verifies tokens jose signs; this package's tests check both directions. It
  needs a runtime with ML-DSA in Web Crypto, such as Node.js 24.7 or later.
- **[go-jose](https://pkg.go.dev/github.com/go-jose/go-jose/v4) for Go.**
  Version 4.1.9 lists ML-DSA-44, ML-DSA-65 and ML-DSA-87 and the `AKP` key
  type, and requires Go 1.27 or later for them. This package's tests do not
  cover it.

Many other JOSE and OpenID Connect libraries did not verify ML-DSA yet. Check
the library behind each client and API before you switch it, and keep ES256 as
the default until they do.

## Run it locally first

The [local identity provider](../typescript/docs/guides/run-a-local-identity-provider.md) (TypeScript; [Rust](../rust/docs/guides/run-a-local-identity-provider.md)) takes these
settings in its configuration file: `signingKey` or `signingAlgorithms` for
its keys, and `idTokenSignedResponseAlg`, `accessTokenFormat` and
`accessTokenSignedResponseAlg` on each client. Its clients get opaque access
tokens unless they set `"accessTokenFormat": "jwt"`, which
`accessTokenSignedResponseAlg` requires. It refuses to start when a client asks
for an algorithm it has no key for or a token would exceed its budget, so you
can try a change against your own clients before you deploy it.
