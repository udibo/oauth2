## [0.142.2](https://github.com/udibo/oauth2/compare/0.142.1...0.142.2) (2027-01-01)

### Bug Fixes

* **identity:** keep access tokens out of failed profile errors ([#1971](https://github.com/udibo/oauth2/issues/1971)) ([ebe5486](https://github.com/udibo/oauth2/commit/ebe54860f230a5b0698eb155332b594ebd33e12f)), closes [#1970](https://github.com/udibo/oauth2/issues/1970)

## [0.142.1](https://github.com/udibo/oauth2/compare/0.142.0...0.142.1) (2027-01-01)

### Bug Fixes

* **identity:** keep an echoed client secret out of unusual connector errors ([#1969](https://github.com/udibo/oauth2/issues/1969)) ([c6d0885](https://github.com/udibo/oauth2/commit/c6d08854a6113de2159f70dac986bd804ce07cff)), closes [#1968](https://github.com/udibo/oauth2/issues/1968) [#1957](https://github.com/udibo/oauth2/issues/1957)

## [0.142.0](https://github.com/udibo/oauth2/compare/0.141.1...0.142.0) (2027-01-01)

### Features

* choose how sign-in connectors send the client secret in every port ([#1968](https://github.com/udibo/oauth2/issues/1968)) ([8f0f1f8](https://github.com/udibo/oauth2/commit/8f0f1f82b73b11264aa3898026cb91be64bc2383)), closes [#1956](https://github.com/udibo/oauth2/issues/1956) [#1955](https://github.com/udibo/oauth2/issues/1955)

## [0.141.1](https://github.com/udibo/oauth2/compare/0.141.0...0.141.1) (2026-12-31)

### Bug Fixes

* **typescript:** security fix: trim cookie values in linear time ([#1954](https://github.com/udibo/oauth2/issues/1954)) ([097635d](https://github.com/udibo/oauth2/commit/097635d7c09e8421563ed833c391fb0918e11a20)). Upgrade to this version.

## [0.141.0](https://github.com/udibo/oauth2/compare/0.140.0...0.141.0) (2026-12-31)

### Features

* **typescript:** choose how sign-in connectors send the client secret ([#1956](https://github.com/udibo/oauth2/issues/1956)) ([1758ceb](https://github.com/udibo/oauth2/commit/1758cebf5d2ad27dc4c159e8ebba8f4aa3e68ee2))

## [0.140.0](https://github.com/udibo/oauth2/compare/0.139.1...0.140.0) (2026-12-30)

### Features

* **typescript:** keep access to a connected account ([#1950](https://github.com/udibo/oauth2/issues/1950)) ([d707dd5](https://github.com/udibo/oauth2/commit/d707dd57e6785d4a1efd36367e45f393afb1c8f9)), closes [#1949](https://github.com/udibo/oauth2/issues/1949)

## [0.139.1](https://github.com/udibo/oauth2/compare/0.139.0...0.139.1) (2026-12-30)

### Bug Fixes

* **typescript:** retry a failed key fetch after 1 second while JwksTokenReader has no keys ([#1945](https://github.com/udibo/oauth2/issues/1945)) ([9301d61](https://github.com/udibo/oauth2/commit/9301d61a477417a23eb5119796961d7d5bc612b0))

## [0.139.0](https://github.com/udibo/oauth2/compare/0.138.1...0.139.0) (2026-12-30)

### ⚠ BREAKING CHANGES

* **typescript:** call `new EncryptedCookieAuthRequestStorage(options)`.

## Testing

`pnpm check`, the Express and Hono BFF tests, and every language's
`export-map.ts --check` pass.

## Related Issues

None.
* code that reads an absent scope as "no permissions" must also check for an empty one, and token readers use scp only when scope is absent. See upgrades/empty-scope.md in your language directory.

Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01YPqZesKFjv8Hr6DBtBNFQK

### Bug Fixes

* keep an empty granted scope apart from an absent one ([#1937](https://github.com/udibo/oauth2/issues/1937)) ([422c67c](https://github.com/udibo/oauth2/commit/422c67cb76c35c30fdb28377c4960d4e92c698e3))

### Code Refactoring

* **typescript:** remove the encryptedCookieAuthRequestStorage function ([#1941](https://github.com/udibo/oauth2/issues/1941)) ([7de5b30](https://github.com/udibo/oauth2/commit/7de5b306ffe4330ac9a35b0fbd5408c0d5928333))

## [0.138.1](https://github.com/udibo/oauth2/compare/0.138.0...0.138.1) (2026-12-29)

### Bug Fixes

* decline unusable imported PBKDF2 hashes instead of throwing ([#1925](https://github.com/udibo/oauth2/issues/1925)) ([b20233e](https://github.com/udibo/oauth2/commit/b20233e46992aa732a1046ebaf1a762d152cabbc))

## [0.138.0](https://github.com/udibo/oauth2/compare/0.137.1...0.138.0) (2026-12-29)

### ⚠ BREAKING CHANGES

* keep server error messages private when expose is set (#1923)
* check the callback issuer and token type in clients with fixed endpoints (#1922)

### Bug Fixes

* check the callback issuer and token type in clients with fixed endpoints ([#1922](https://github.com/udibo/oauth2/issues/1922)) ([3191f2b](https://github.com/udibo/oauth2/commit/3191f2b078f37183e71d38c3dda1f0c44faaefa2))
* keep server error messages private when expose is set ([#1923](https://github.com/udibo/oauth2/issues/1923)) ([d9c6312](https://github.com/udibo/oauth2/commit/d9c6312acaba87e531314d1320b8bc487797d3fa))
* **server:** refresh the bundled Public Suffix List ([#1920](https://github.com/udibo/oauth2/issues/1920)) ([b40e455](https://github.com/udibo/oauth2/commit/b40e45588b7b2dfb952c6c56dd40740e4ea8acdb)), closes [#1913](https://github.com/udibo/oauth2/issues/1913) [#1913](https://github.com/udibo/oauth2/issues/1913)

## [0.137.1](https://github.com/udibo/oauth2/compare/0.137.0...0.137.1) (2026-12-27)

### Bug Fixes

* **identity:** use a fixed mixed password budget in TypeScript ([#1904](https://github.com/udibo/oauth2/issues/1904)) ([bcd39cd](https://github.com/udibo/oauth2/commit/bcd39cd7039c1899b2ef470945ba8569d76cca38))

## [0.137.0](https://github.com/udibo/oauth2/compare/0.136.0...0.137.0) (2026-12-27)

### Features

* **identity:** support native Argon2id and staged password migration in TypeScript ([#1890](https://github.com/udibo/oauth2/issues/1890)) ([ab8cb27](https://github.com/udibo/oauth2/commit/ab8cb2785426e23a28477b795479fb37289bd5bd))

## [0.136.0](https://github.com/udibo/oauth2/compare/0.135.0...0.136.0) (2026-12-27)

### ⚠ BREAKING CHANGES

* require PKCE or an authenticated OpenID Connect nonce for authorization codes (#1854)

### Bug Fixes

* require PKCE or an authenticated OpenID Connect nonce for authorization codes ([#1854](https://github.com/udibo/oauth2/issues/1854)) ([1f968bd](https://github.com/udibo/oauth2/commit/1f968bd944d622688a6bb08efd020d04689ff3e5)), closes [#490](https://github.com/udibo/oauth2/issues/490)

## [0.135.0](https://github.com/udibo/oauth2/compare/0.134.3...0.135.0) (2026-12-27)

### ⚠ BREAKING CHANGES

* require expiry by default for signed token exchange subjects (#1855)
* **typescript:** wrap held session identifiers and generated key bytes (#1860)
* **typescript:** make the passkey verifier an optional npm peer (#1853)
* **typescript:** preserve the refresh grant across narrower access requests (#1852)
* **typescript:** label numeric application times and preserve stored keys (#1849)
* **typescript:** name Express adapter interfaces directly (#1842)
* **typescript:** await stale key refresh and recheck the hard deadline (#1836)

### Bug Fixes

* **typescript:** await stale key refresh and recheck the hard deadline ([#1836](https://github.com/udibo/oauth2/issues/1836)) ([910bc23](https://github.com/udibo/oauth2/commit/910bc23a76432f145eb5ee3d037f428ad6e02248)), closes [#1811](https://github.com/udibo/oauth2/issues/1811) [#490](https://github.com/udibo/oauth2/issues/490)
* **typescript:** keep interface renames stable across migration runs ([#1872](https://github.com/udibo/oauth2/issues/1872)) ([04bfdc2](https://github.com/udibo/oauth2/commit/04bfdc29a5863e9b98f9c8ca655b32fe99c68f7e))
* **typescript:** preserve the refresh grant across narrower access requests ([#1852](https://github.com/udibo/oauth2/issues/1852)) ([520cc49](https://github.com/udibo/oauth2/commit/520cc491eadc99554993aaa2045404a43477ce46)), closes [#1824](https://github.com/udibo/oauth2/issues/1824) [#490](https://github.com/udibo/oauth2/issues/490)
* require expiry by default for signed token exchange subjects ([#1855](https://github.com/udibo/oauth2/issues/1855)) ([38088f3](https://github.com/udibo/oauth2/commit/38088f37706e3d743e21c5d6b8d5181921d21554)), closes [#490](https://github.com/udibo/oauth2/issues/490)
* **typescript:** wrap held session identifiers and generated key bytes ([#1860](https://github.com/udibo/oauth2/issues/1860)) ([ba7d511](https://github.com/udibo/oauth2/commit/ba7d511476a89f9324ee805058f2d26dc3449033))

### Performance Improvements

* **typescript:** make the passkey verifier an optional npm peer ([#1853](https://github.com/udibo/oauth2/issues/1853)) ([475a776](https://github.com/udibo/oauth2/commit/475a776c0fb2283ef08c48d7fa3ff4f8132ebccb))

### Code Refactoring

* **typescript:** label numeric application times and preserve stored keys ([#1849](https://github.com/udibo/oauth2/issues/1849)) ([6cbab06](https://github.com/udibo/oauth2/commit/6cbab065869825aef7398e6a548a4691f9b5f497)), closes [#1813](https://github.com/udibo/oauth2/issues/1813) [#490](https://github.com/udibo/oauth2/issues/490)
* **typescript:** name Express adapter interfaces directly ([#1842](https://github.com/udibo/oauth2/issues/1842)) ([d2b5365](https://github.com/udibo/oauth2/commit/d2b5365c4e6d857ed88372588e51573b0d814dd1)), closes [#1812](https://github.com/udibo/oauth2/issues/1812) [#490](https://github.com/udibo/oauth2/issues/490)

## [0.134.3](https://github.com/udibo/oauth2/compare/0.134.2...0.134.3) (2026-12-26)

### Bug Fixes

* name the required CSRF header and sign-in guide on session requests ([#1802](https://github.com/udibo/oauth2/issues/1802)) ([c3ee76c](https://github.com/udibo/oauth2/commit/c3ee76c7d45d511a7710892d32d39b5fa4d7f2e2))
* retain permission check refusal metadata across seven clients ([#1767](https://github.com/udibo/oauth2/issues/1767)) ([0f4e717](https://github.com/udibo/oauth2/commit/0f4e717c90f2146e958df526f477b8e1685536a2))

## [0.134.2](https://github.com/udibo/oauth2/compare/0.134.1...0.134.2) (2026-12-26)

### Bug Fixes

* align logout timing and replay retention with shared defaults ([#1799](https://github.com/udibo/oauth2/issues/1799)) ([b0520ea](https://github.com/udibo/oauth2/commit/b0520ea835820d336f7eee8b48bf3904b6656cf2)), closes [#1725](https://github.com/udibo/oauth2/issues/1725)

## [0.134.1](https://github.com/udibo/oauth2/compare/0.134.0...0.134.1) (2026-12-26)

### Bug Fixes

* omit previously empty metadata arrays except response_types_supported ([#1786](https://github.com/udibo/oauth2/issues/1786)) ([a75fa51](https://github.com/udibo/oauth2/commit/a75fa514e390f2056b0d8aaf1271e1a0245c6a96)), closes [#1725](https://github.com/udibo/oauth2/issues/1725)

## [0.134.0](https://github.com/udibo/oauth2/compare/0.133.1...0.134.0) (2026-12-26)

### Features

* offer ES256 and RS256 in development identity providers ([#1762](https://github.com/udibo/oauth2/issues/1762)) ([59ec085](https://github.com/udibo/oauth2/commit/59ec085d38d95b943b560d02e1e9c21d88629ee7)), closes [#1723](https://github.com/udibo/oauth2/issues/1723)

### Bug Fixes

* finish sign-out when the provider omits its revocation endpoint ([#1784](https://github.com/udibo/oauth2/issues/1784)) ([6f1a1fa](https://github.com/udibo/oauth2/commit/6f1a1fa416c9d34c00302bd94cd897c8dba93038)), closes [#1723](https://github.com/udibo/oauth2/issues/1723)
* return invalid_request instead of invalid_grant for refused exchange tokens ([#1777](https://github.com/udibo/oauth2/issues/1777)) ([023b569](https://github.com/udibo/oauth2/commit/023b5698691e9d7efda956dc3e363bbe21f2526b)), closes [#1725](https://github.com/udibo/oauth2/issues/1725)

## Compatibility notes

- Discovery documents previously returned empty arrays for some configured lists. They now omit empty arrays (RFC 8414 §3.2). The required `response_types_supported` list stays present even when empty for client compatibility (RFC 8414 §2).
- Token exchange now returns `invalid_request` instead of `invalid_grant` for rejected subject or actor tokens (RFC 8693 §2.2.2). Resource and audience failures still return `invalid_target`.

## [0.133.1](https://github.com/udibo/oauth2/compare/0.133.0...0.133.1) (2026-12-26)

Discord sign-in failed from October 14, 2026, when [Discord began sending the callback issuer](https://docs.discord.com/developers/change-log).
Version 0.133.1 fixes sign-in by checking `iss=https://discord.com` and using S256 PKCE.
Restart any sign-in begun before upgrading.

### Bug Fixes

* load password verifiers on Workers ([#1738](https://github.com/udibo/oauth2/issues/1738)) ([4365083](https://github.com/udibo/oauth2/commit/4365083e8813ccf432f3efa486a0b5c9c432c09f)), closes [#1728](https://github.com/udibo/oauth2/issues/1728)
* return invalid_grant when a replay revokes a token before its read-back ([#1721](https://github.com/udibo/oauth2/issues/1721)) ([6d48ef9](https://github.com/udibo/oauth2/commit/6d48ef9137d6519d6e56d45894987cc68e13557a)), closes [#1716](https://github.com/udibo/oauth2/issues/1716) [#1717](https://github.com/udibo/oauth2/issues/1717) [#785](https://github.com/udibo/oauth2/issues/785) [#1687](https://github.com/udibo/oauth2/issues/1687)
* validate the Discord callback issuer and use S256 PKCE in all eight languages ([#1718](https://github.com/udibo/oauth2/issues/1718)) ([2e0e69f](https://github.com/udibo/oauth2/commit/2e0e69fac3a6cbf0a86f893eb5cd78c85f77f066))

## [0.133.0](https://github.com/udibo/oauth2/compare/0.132.0...0.133.0) (2026-12-26)

### Features

* accept Ed25519 ID tokens when DirectClient opts in to EdDSA ([#1673](https://github.com/udibo/oauth2/issues/1673)) ([1fd29dc](https://github.com/udibo/oauth2/commit/1fd29dc7cb4c7c8ebda87b6861e499f0f826e9c4)), closes [#1620](https://github.com/udibo/oauth2/issues/1620)

## [0.132.0](https://github.com/udibo/oauth2/compare/0.131.0...0.132.0) (2026-12-26)

### Features

* add Express BFF sign-in routes and page middleware ([#1655](https://github.com/udibo/oauth2/issues/1655)) ([d8fa3b1](https://github.com/udibo/oauth2/commit/d8fa3b176022de32dd0ef8d7e837e651fd339c85)), closes [#1627](https://github.com/udibo/oauth2/issues/1627)

### Bug Fixes

* align the React Router template with its Node dependencies ([#1665](https://github.com/udibo/oauth2/issues/1665)) ([a3711d1](https://github.com/udibo/oauth2/commit/a3711d13cce9409cb8e84c8102b85be032866fa8))

## [0.131.0](https://github.com/udibo/oauth2/compare/0.130.1...0.131.0) (2026-12-26)

### Features

* enforce dpop_jkt in TypeScript, storage only in Ruby and PHP ([#1638](https://github.com/udibo/oauth2/issues/1638)) ([b143c03](https://github.com/udibo/oauth2/commit/b143c034d9f7aad5449ad914a39729ee4476686f)), closes [#785](https://github.com/udibo/oauth2/issues/785)

## [0.130.1](https://github.com/udibo/oauth2/compare/0.130.0...0.130.1) (2026-12-26)

### Bug Fixes

* handle malformed BFF cookies on Hono 4.7 ([#1639](https://github.com/udibo/oauth2/issues/1639)) ([71832f1](https://github.com/udibo/oauth2/commit/71832f10a65efaee99ecdacb9d2c018aade0d282)), closes [#1625](https://github.com/udibo/oauth2/issues/1625)

## [0.130.0](https://github.com/udibo/oauth2/compare/0.129.0...0.130.0) (2026-12-26)

### Features

* **identity:** add a Microsoft sign-in connector ([#1631](https://github.com/udibo/oauth2/issues/1631)) ([d23e65a](https://github.com/udibo/oauth2/commit/d23e65aae744afa416ae8b160dd630ecf089946a)), closes [#1619](https://github.com/udibo/oauth2/issues/1619) [#1630](https://github.com/udibo/oauth2/issues/1630) [#1619](https://github.com/udibo/oauth2/issues/1619) [#1619](https://github.com/udibo/oauth2/issues/1619)

## [0.129.0](https://github.com/udibo/oauth2/compare/0.128.2...0.129.0) (2026-12-24)

### Features

* **hono:** support Hono 5 ([#1624](https://github.com/udibo/oauth2/issues/1624)) ([3ef4093](https://github.com/udibo/oauth2/commit/3ef40932fbb6f420b36bf1e64ef0e5c3fa6f96ea)), closes [#1621](https://github.com/udibo/oauth2/issues/1621)

## [0.128.2](https://github.com/udibo/oauth2/compare/0.128.1...0.128.2) (2026-12-24)

### Bug Fixes

* agree on request and key fetch timeouts ([#826](https://github.com/udibo/oauth2/issues/826)) ([193e3f2](https://github.com/udibo/oauth2/commit/193e3f20ecad4a3a54d20476c6646f7f4c431459))

## [0.128.1](https://github.com/udibo/oauth2/compare/0.128.0...0.128.1) (2026-12-24)

### Bug Fixes

* **express:** answer a host name ending in a dot with 400 ([#1617](https://github.com/udibo/oauth2/issues/1617)) ([488fbdc](https://github.com/udibo/oauth2/commit/488fbdc9538abb2e97a1de028631fabfac0df493))

## [0.128.0](https://github.com/udibo/oauth2/compare/0.127.0...0.128.0) (2026-12-24)

### Features

* opt-in introspection cache in Go, Rust, Python and Java ([#1614](https://github.com/udibo/oauth2/issues/1614)) ([912047f](https://github.com/udibo/oauth2/commit/912047f7df2041d82b2f7af431d87d9c2b1adca1)), closes [#1101](https://github.com/udibo/oauth2/issues/1101)

## [0.127.0](https://github.com/udibo/oauth2/compare/0.126.0...0.127.0) (2026-12-24)

### Features

* verify ML-DSA ID tokens in the Rust, Python, Java and Ruby clients ([#1613](https://github.com/udibo/oauth2/issues/1613)) ([977152b](https://github.com/udibo/oauth2/commit/977152bfa311351d869b98ef05c3b4eb7f667d6c)), closes [#1097](https://github.com/udibo/oauth2/issues/1097)

### Bug Fixes

* **server:** refresh the Public Suffix List in every language ([#1611](https://github.com/udibo/oauth2/issues/1611)) ([440cf67](https://github.com/udibo/oauth2/commit/440cf67ebcdec1b82fd1296a38d89d73b1109ea6))
* refuse a request host that ends in a dot before application hooks ([#1612](https://github.com/udibo/oauth2/issues/1612)) ([619b96b](https://github.com/udibo/oauth2/commit/619b96bee8d1c3b36de9633c9840c22f118c9dfd))

## [0.126.0](https://github.com/udibo/oauth2/compare/0.125.1...0.126.0) (2026-12-19)

### Features

* **identity:** accept related passkey origins and *.localhost callbacks ([#1547](https://github.com/udibo/oauth2/issues/1547)) ([be46d39](https://github.com/udibo/oauth2/commit/be46d39f6e83b243c80f261ee058966a8c8f8fbf))

### Bug Fixes

* **identity:** hold invalid sign-in code checks to the failed sign-in floor ([#1539](https://github.com/udibo/oauth2/issues/1539)) ([f5ae448](https://github.com/udibo/oauth2/commit/f5ae44862e7d511b582405b87d61db0fbe3b8a30))
* **identity:** spend the same PBKDF2 work on legacy and current password checks ([#1540](https://github.com/udibo/oauth2/issues/1540)) ([872dd34](https://github.com/udibo/oauth2/commit/872dd34022af004c3d8437eba872653ecb6db22b))

## [0.125.1](https://github.com/udibo/oauth2/compare/0.125.0...0.125.1) (2026-12-18)

### Bug Fixes

* **identity:** bind sign-in codes to the account they were issued for ([#1542](https://github.com/udibo/oauth2/issues/1542)) ([b1dc08c](https://github.com/udibo/oauth2/commit/b1dc08c6061da51645642358c4fd4de45a87eea9))
* **identity:** record an attempt when no sign-in code is active ([#1541](https://github.com/udibo/oauth2/issues/1541)) ([3c945fb](https://github.com/udibo/oauth2/commit/3c945fbf00932b79124432abea562b59af2202c6))

## [0.125.0](https://github.com/udibo/oauth2/compare/0.124.0...0.125.0) (2026-12-13)

### Features

* opt-in cache for IntrospectionTokenReader answers ([#1100](https://github.com/udibo/oauth2/issues/1100)) ([f921a24](https://github.com/udibo/oauth2/commit/f921a24ee915f25f06a68aa3cdc18438c33676f5))
* post-quantum ID tokens in cookie-session BFFs ([#1098](https://github.com/udibo/oauth2/issues/1098)) ([b473605](https://github.com/udibo/oauth2/commit/b473605fabe308e6855a4115a954ae9d2e539954))

## [0.124.0](https://github.com/udibo/oauth2/compare/0.123.0...0.124.0) (2026-12-10)

### ⚠ BREAKING CHANGES

* **server:** a loopback redirect URI matches only as written (#1064)

### Bug Fixes

* **server:** a loopback redirect URI matches only as written ([#1064](https://github.com/udibo/oauth2/issues/1064)) ([805b4b0](https://github.com/udibo/oauth2/commit/805b4b0e176cf8f277eddd3f9621cc412be49373)), closes [#664](https://github.com/udibo/oauth2/issues/664) [#692](https://github.com/udibo/oauth2/issues/692) [#691](https://github.com/udibo/oauth2/issues/691) [#724](https://github.com/udibo/oauth2/issues/724)

## [0.123.0](https://github.com/udibo/oauth2/compare/0.122.0...0.123.0) (2026-12-10)

### ⚠ BREAKING CHANGES

* **server:** a ResourceServer without dpop refuses a Bearer token that carries cnf.jkt; set acceptBoundTokensAsBearer to keep the old behavior.

### Bug Fixes

* **server:** refuse DPoP-bound tokens presented as Bearer by default ([#1075](https://github.com/udibo/oauth2/issues/1075)) ([4811c4a](https://github.com/udibo/oauth2/commit/4811c4a282f5364500d237eca9dca949d8fbe6da)), closes [#1020](https://github.com/udibo/oauth2/issues/1020)

## [0.122.0](https://github.com/udibo/oauth2/compare/0.121.4...0.122.0) (2026-12-10)

### Features

* **bff:** match back-channel logout on the OP subject and refuse replayed logout tokens ([#1074](https://github.com/udibo/oauth2/issues/1074)) ([c83049f](https://github.com/udibo/oauth2/commit/c83049f785ee6f4577e2b5c928ab1fd8fc6d6e8c)), closes [#1018](https://github.com/udibo/oauth2/issues/1018) [#1019](https://github.com/udibo/oauth2/issues/1019)

## [0.121.4](https://github.com/udibo/oauth2/compare/0.121.3...0.121.4) (2026-12-10)

### Bug Fixes

* **client:** an expires_in of 0 means the token has expired ([#1053](https://github.com/udibo/oauth2/issues/1053)) ([dfedb70](https://github.com/udibo/oauth2/commit/dfedb70e569788be427c2983c558356e8f4baf20))
* **bff:** keep proxied Locations same-origin and responses private ([#1052](https://github.com/udibo/oauth2/issues/1052)) ([40b9ee2](https://github.com/udibo/oauth2/commit/40b9ee2aff1c0c5bcc6bb560b8ffcc1fcb74e180)), closes [#1025](https://github.com/udibo/oauth2/issues/1025) [#1025](https://github.com/udibo/oauth2/issues/1025)
* **server:** never match a redirect host with an invalid punycode label ([#1057](https://github.com/udibo/oauth2/issues/1057)) ([f2e8d53](https://github.com/udibo/oauth2/commit/f2e8d535d9c046c4831257b6e37e058757143a58)), closes [#1029](https://github.com/udibo/oauth2/issues/1029) [#1029](https://github.com/udibo/oauth2/issues/1029)
* **identity:** refuse an unknown protectionMode and out-of-range limits ([#1050](https://github.com/udibo/oauth2/issues/1050)) ([d9921ba](https://github.com/udibo/oauth2/commit/d9921ba6c64e7d845931d055028beacbeb037d97)), closes [#692](https://github.com/udibo/oauth2/issues/692)
* **client:** refuse token responses with misshapen members ([#1047](https://github.com/udibo/oauth2/issues/1047)) ([8fa9e69](https://github.com/udibo/oauth2/commit/8fa9e691326f2999dabfffc1ff339b88f2abb9db)), closes [#1034](https://github.com/udibo/oauth2/issues/1034) [#1034](https://github.com/udibo/oauth2/issues/1034)
* **bff:** treat a lone quote as a malformed cookie value ([#1065](https://github.com/udibo/oauth2/issues/1065)) ([8d832d0](https://github.com/udibo/oauth2/commit/8d832d0d0f751234408d85c1fd430e4546c9953c)), closes [#1030](https://github.com/udibo/oauth2/issues/1030) [#1052](https://github.com/udibo/oauth2/issues/1052) [#1030](https://github.com/udibo/oauth2/issues/1030)

## [0.121.3](https://github.com/udibo/oauth2/compare/0.121.2...0.121.3) (2026-12-10)

### Bug Fixes

* **client:** refuse an empty expected issuer ([#1048](https://github.com/udibo/oauth2/issues/1048)) ([8e78237](https://github.com/udibo/oauth2/commit/8e782379b709b08e23de128cb28c3681cf84fbed)), closes [#692](https://github.com/udibo/oauth2/issues/692)

## [0.121.2](https://github.com/udibo/oauth2/compare/0.121.1...0.121.2) (2026-12-10)

### Bug Fixes

* **client:** read invalid_token only from the token's own challenge ([#1045](https://github.com/udibo/oauth2/issues/1045)) ([f007e21](https://github.com/udibo/oauth2/commit/f007e21dcfa950c936d65b4f4cf4c087991545d5)), closes [#1016](https://github.com/udibo/oauth2/issues/1016) [#1016](https://github.com/udibo/oauth2/issues/1016)

## [0.121.1](https://github.com/udibo/oauth2/compare/0.121.0...0.121.1) (2026-12-09)

### Bug Fixes

* **identity:** refuse passkey encodings two parsers could read differently ([#985](https://github.com/udibo/oauth2/issues/985)) ([fae1318](https://github.com/udibo/oauth2/commit/fae1318bc5a664d71a0634deacd91161155d5935))

## [0.121.0](https://github.com/udibo/oauth2/compare/0.120.0...0.121.0) (2026-12-09)

### ⚠ BREAKING CHANGES

* **identity:** PasskeyService throws a TypeError from every start and finish call when relyingParty.origins holds an origin that is not a serialised https origin (or http on localhost) whose host is the RP ID or a subdomain of it. Rust PasskeyRelyingParty::new returns PasskeyConfigError::Origin for it. See "Passkey origins must be on the RP ID" in docs/upgrade-to-1.0.md.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01YPqZeoUuKbrCeFu13Wn2QU

### Bug Fixes

* **identity:** passkey ceremony vectors and one relying-party origin rule across languages ([#974](https://github.com/udibo/oauth2/issues/974)) ([c2de515](https://github.com/udibo/oauth2/commit/c2de515ae7ddd71d030ed658693fcc631acb0118))

## [0.120.0](https://github.com/udibo/oauth2/compare/0.119.1...0.120.0) (2026-12-09)

### ⚠ BREAKING CHANGES

* **identity:** ExternalAuthFlow.start throws configuration for a callback URI that is plain http on a host other than localhost, 127.0.0.1 or [::1], or carries user information or a fragment. githubProvider refuses a callback iss other than https://github.com and a non-positive or non-integer user id.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01YPqZeoUuKbrCeFu13Wn2QU
* **identity:** oauth2Provider throws a configuration error for a
non-https endpoint or issuer (loopback http aside) and for a reserved
authorization parameter; a callback with iss and no configured issuer
fails with invalid_callback; raw is {} without a UserInfo endpoint. In
Rust, OAuth2Provider reports the same configuration errors from every
start and finish. See "The generic OAuth 2.0 connector checks its
configuration and callbacks more strictly" in docs/upgrade-to-1.0.md.

### Bug Fixes

* **identity:** align the generic OAuth 2.0 connector across languages ([#964](https://github.com/udibo/oauth2/issues/964)) ([9b42430](https://github.com/udibo/oauth2/commit/9b42430ea02224bba228b9a9a4ae6392f2fe9da6)), closes [#692](https://github.com/udibo/oauth2/issues/692) [#724](https://github.com/udibo/oauth2/issues/724)
* **identity:** fixed-host provider scenarios and one callback URI rule across languages ([#969](https://github.com/udibo/oauth2/issues/969)) ([b561650](https://github.com/udibo/oauth2/commit/b56165010a2cf3e78096e761fa85d762ef1d1fc5))

## [0.119.1](https://github.com/udibo/oauth2/compare/0.119.0...0.119.1) (2026-12-09)

### Bug Fixes

* **url:** refuse a return_to naming the resolution host; client scenarios for fixed endpoints and device flow ([#959](https://github.com/udibo/oauth2/issues/959)) ([b221b3f](https://github.com/udibo/oauth2/commit/b221b3f81400c5475393ad99ffcfe4af8e553189))

## [0.119.0](https://github.com/udibo/oauth2/compare/0.118.0...0.119.0) (2026-12-09)

### ⚠ BREAKING CHANGES

* **bff:** Rust BackchannelLogout.verifier is now Option<Arc<dyn LogoutTokenVerifier>>; BackchannelLogout::new(verifier) is unchanged and BackchannelLogout::default() verifies with the client. TypeScript is not affected.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01YPqZeoUuKbrCeFu13Wn2QU

### Features

* **bff:** verify back-channel logout tokens with the client's keys by default ([#954](https://github.com/udibo/oauth2/issues/954)) ([f25bcd4](https://github.com/udibo/oauth2/commit/f25bcd405aec9829dad904b0857e258c84aefb0e))

## [0.118.0](https://github.com/udibo/oauth2/compare/0.117.1...0.118.0) (2026-12-09)

### ⚠ BREAKING CHANGES

* **client:** DirectClient with explicit authorization or device authorization endpoints needs endpoints.jwks or idTokenKeys plus expectedIssuer; HonoBff refuses a client that cannot verify ID tokens.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01YPqZeoUuKbrCeFu13Wn2QU

### Bug Fixes

* **client:** verify ID token signatures in DirectClient and HonoBff ([#940](https://github.com/udibo/oauth2/issues/940)) ([7b601a2](https://github.com/udibo/oauth2/commit/7b601a2fcd61564b59058c9e1c5119d7a4c47781))

## [0.117.1](https://github.com/udibo/oauth2/compare/0.117.0...0.117.1) (2026-12-09)

### Bug Fixes

* **identity:** align external ID token, JWKS and UserInfo checks ([#934](https://github.com/udibo/oauth2/issues/934)) ([dd0b9f4](https://github.com/udibo/oauth2/commit/dd0b9f49d8d71bc9b7e429d21cb34feba64b6f92))

## [0.117.0](https://github.com/udibo/oauth2/compare/0.116.1...0.117.0) (2026-12-09)

### ⚠ BREAKING CHANGES

* **identity:** External sign-in connectors previously accepted ID tokens
from the token endpoint without a signature check; they now verify them
against the provider's JWKS, and a provider whose discovery document has no
jwks_uri fails with configuration. A UserInfo address is now unverified
unless UserInfo itself says email_verified: true, and a UserInfo response for
another subject refuses the sign-in.


Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>

### Bug Fixes

* **identity:** verify external ID token signatures and align claim checks ([#923](https://github.com/udibo/oauth2/issues/923)) ([e577237](https://github.com/udibo/oauth2/commit/e577237882df009c3cd6f881911ef815801cdc34))

## [0.116.1](https://github.com/udibo/oauth2/compare/0.116.0...0.116.1) (2026-12-09)

### Bug Fixes

* **identity:** an empty sign-in identifier names no account ([#892](https://github.com/udibo/oauth2/issues/892)) ([12c3ff6](https://github.com/udibo/oauth2/commit/12c3ff6961dc99f9aa8dd38cba5a93a72db88f17))

## [0.116.0](https://github.com/udibo/oauth2/compare/0.115.0...0.116.0) (2026-12-09)

### ⚠ BREAKING CHANGES

* **testing:** runTokenRotationContractTests (and the Rust, Go, Python
and Java rotation contract suites) has a new case. A token store whose
revoke can miss a rotation in flight (answering false before the
rotated-out tombstone is visible, or removing a token a rotation has
claimed while it still commits) now fails it.

### Bug Fixes

* **testing:** check that a revoke racing a rotation leaves the family revocable ([#875](https://github.com/udibo/oauth2/issues/875)) ([f195a09](https://github.com/udibo/oauth2/commit/f195a097f2c1ed080659f161c6613691537a47ff))

## [0.115.0](https://github.com/udibo/oauth2/compare/0.114.10...0.115.0) (2026-12-09)

### Features

* **identity:** let tests inject the failed-sign-in floor's sleeper ([#868](https://github.com/udibo/oauth2/issues/868)) ([052461b](https://github.com/udibo/oauth2/commit/052461b6cb128092b9a93311bdc5bf2368cc1587)), closes [#863](https://github.com/udibo/oauth2/issues/863) [#863](https://github.com/udibo/oauth2/issues/863)

## [0.114.10](https://github.com/udibo/oauth2/compare/0.114.9...0.114.10) (2026-12-09)

### Bug Fixes

* **jwks:** stop serving cached keys after 24 hours of failed refreshes ([#861](https://github.com/udibo/oauth2/issues/861)) ([56badc4](https://github.com/udibo/oauth2/commit/56badc458770c14fe92fcf69b2ff6a992a6ce062))
* **identity:** verify passlib PBKDF2 hashes on import ([#852](https://github.com/udibo/oauth2/issues/852)) ([0fcd0f0](https://github.com/udibo/oauth2/commit/0fcd0f03c3e052b3ada3d59cf307e32122d0ef3b))

## [0.114.9](https://github.com/udibo/oauth2/compare/0.114.8...0.114.9) (2026-12-08)

### Bug Fixes

* **server:** keep scp out of JWT access tokens built with user claims ([#848](https://github.com/udibo/oauth2/issues/848)) ([376bcbe](https://github.com/udibo/oauth2/commit/376bcbe8832dce2e7ac21bcb188d19a3c29be84a))

## [0.114.8](https://github.com/udibo/oauth2/compare/0.114.7...0.114.8) (2026-12-08)

### Bug Fixes

* **adapters:** refuse a repeated Host header and a host name ending in a dot ([#845](https://github.com/udibo/oauth2/issues/845)) ([e5d51e6](https://github.com/udibo/oauth2/commit/e5d51e63db371546d1e834e32a1088750b22a0da))

## [0.114.7](https://github.com/udibo/oauth2/compare/0.114.6...0.114.7) (2026-12-08)

### Bug Fixes

* **client:** keep no access token expiry for an expires_in that is not a positive number ([#840](https://github.com/udibo/oauth2/issues/840)) ([51694f5](https://github.com/udibo/oauth2/commit/51694f5453f275570633d2a542c3c490a67b84e4))

## [0.114.6](https://github.com/udibo/oauth2/compare/0.114.5...0.114.6) (2026-12-08)

### Bug Fixes

* **identity:** accept current Django PBKDF2 iteration counts in imported hashes ([#836](https://github.com/udibo/oauth2/issues/836)) ([f7642d3](https://github.com/udibo/oauth2/commit/f7642d34909dbdfa073eb90c63c8071383fdfac7))

## [0.114.5](https://github.com/udibo/oauth2/compare/0.114.4...0.114.5) (2026-12-08)

### Bug Fixes

* harden BFF proxy paths, bound max_age=0 and limit passkey ceremonies ([#806](https://github.com/udibo/oauth2/issues/806)) ([4fbd874](https://github.com/udibo/oauth2/commit/4fbd874d97447437eda7c16028f4d864b33ee103))

## [0.114.4](https://github.com/udibo/oauth2/compare/0.114.3...0.114.4) (2026-12-08)

### Bug Fixes

* throttle mail flows by default and close the remaining round-1 review findings ([#799](https://github.com/udibo/oauth2/issues/799)) ([07526d6](https://github.com/udibo/oauth2/commit/07526d6cde7175489828c2ccf1c97d1c8655976c)), closes [#797](https://github.com/udibo/oauth2/issues/797)

## [0.114.3](https://github.com/udibo/oauth2/compare/0.114.2...0.114.3) (2026-12-08)

### Bug Fixes

* refuse dot segments in BFF proxy paths and evict the oldest pending sign-in ([#797](https://github.com/udibo/oauth2/issues/797)) ([7a45ac5](https://github.com/udibo/oauth2/commit/7a45ac578d84be44b6695df77ec65e6e40dd2998))

## [0.114.2](https://github.com/udibo/oauth2/compare/0.114.1...0.114.2) (2026-12-07)

### Bug Fixes

* refuse non-canonical base64url in signed tokens in every language ([#789](https://github.com/udibo/oauth2/issues/789)) ([1102b0a](https://github.com/udibo/oauth2/commit/1102b0a6cc71a5879bc949cbad49994d0e8c6ac7)), closes [#788](https://github.com/udibo/oauth2/issues/788)

## [0.114.1](https://github.com/udibo/oauth2/compare/0.114.0...0.114.1) (2026-12-07)

### Bug Fixes

* **idp:** redirect after logout only for a client the request names ([#779](https://github.com/udibo/oauth2/issues/779)) ([3c6b34e](https://github.com/udibo/oauth2/commit/3c6b34ec0804fa04ece45a95339148fb0a5dc654))

## [0.114.0](https://github.com/udibo/oauth2/compare/0.113.5...0.114.0) (2026-12-07)

### ⚠ BREAKING CHANGES

* tokens, authorization and device codes, client secrets, TOTP secrets, recovery codes, sign-in link tokens and external sign-in code verifiers are Secret values. Read the value with expose(); a Secret prints and serializes as a placeholder that no store or endpoint accepts. See typescript/docs/upgrade-to-1.0.md.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01YPqZerZELqQRXqN2G7Rj1W

### Features

* wrap tokens, codes and secrets in a Secret type ([#775](https://github.com/udibo/oauth2/issues/775)) ([d0d61f6](https://github.com/udibo/oauth2/commit/d0d61f6bf443f85aea2a1d5ddca938d722f0ed27))

### Bug Fixes

* **idp:** approve prompt=consent when idp dev grants consent automatically ([#776](https://github.com/udibo/oauth2/issues/776)) ([e21911c](https://github.com/udibo/oauth2/commit/e21911c73e44c268528150bfdf1348f8d6a59292))

## [0.113.5](https://github.com/udibo/oauth2/compare/0.113.4...0.113.5) (2026-12-06)

### Bug Fixes

* answer 405 with Allow for a method an endpoint does not serve ([#657](https://github.com/udibo/oauth2/issues/657)) ([9399e9c](https://github.com/udibo/oauth2/commit/9399e9c4e9e5403a93b481cb3be4b2b046b87646)), closes [#318](https://github.com/udibo/oauth2/issues/318) [#290](https://github.com/udibo/oauth2/issues/290)

## [0.113.4](https://github.com/udibo/oauth2/compare/0.113.3...0.113.4) (2026-12-06)

### Bug Fixes

* harden BFF login, dev IdP and client checks from the Rust security review ([#654](https://github.com/udibo/oauth2/issues/654)) ([2012a18](https://github.com/udibo/oauth2/commit/2012a18af98b80447a4e2f38c28b11c8983d9252)), closes [#319](https://github.com/udibo/oauth2/issues/319)

## [0.113.3](https://github.com/udibo/oauth2/compare/0.113.2...0.113.3) (2026-12-06)

### Bug Fixes

* **server:** refuse introspection by a public client ([#653](https://github.com/udibo/oauth2/issues/653)) ([1794c94](https://github.com/udibo/oauth2/commit/1794c94dc056661602f74972dd3d84bde2b02d51)), closes [#319](https://github.com/udibo/oauth2/issues/319)

## [0.113.2](https://github.com/udibo/oauth2/compare/0.113.1...0.113.2) (2026-12-06)

### Bug Fixes

* **identity:** throttle code guessing by default and hold request flows to the floor ([#652](https://github.com/udibo/oauth2/issues/652)) ([7822d08](https://github.com/udibo/oauth2/commit/7822d08de778882d53f56e945ca9ccbb2d3d1706)), closes [#319](https://github.com/udibo/oauth2/issues/319)

## [0.113.1](https://github.com/udibo/oauth2/compare/0.113.0...0.113.1) (2026-12-06)

### Bug Fixes

* **client:** check the dialled address and keep discovery redirects on the issuer's origin ([#651](https://github.com/udibo/oauth2/issues/651)) ([8ab81b0](https://github.com/udibo/oauth2/commit/8ab81b03e9af2ef18fb88f67e26186333cf41c9d)), closes [#319](https://github.com/udibo/oauth2/issues/319)

## [0.113.0](https://github.com/udibo/oauth2/compare/0.112.0...0.113.0) (2026-12-06)

### ⚠ BREAKING CHANGES

* **identity:** give the identity seams plain names, add the 1.0 codemod (#647)

### Bug Fixes

* **identity:** give the identity seams plain names, add the 1.0 codemod ([#647](https://github.com/udibo/oauth2/issues/647)) ([30d6ded](https://github.com/udibo/oauth2/commit/30d6ded4c5aa1792140b3738789050c2308cb50e)), closes [#490](https://github.com/udibo/oauth2/issues/490)

## [0.112.0](https://github.com/udibo/oauth2/compare/0.111.0...0.112.0) (2026-12-06)

### ⚠ BREAKING CHANGES

* **server:** catch services typed for another client or user at compile time (#645)

### Features

* **testing:** run code exchange, device code exchange and rotation contracts across independent handles ([#641](https://github.com/udibo/oauth2/issues/641)) ([3e0045e](https://github.com/udibo/oauth2/commit/3e0045eb69cdde6bbc81f721c5cc1531ad8d33c3)), closes [#436](https://github.com/udibo/oauth2/issues/436)

### Bug Fixes

* **server:** catch services typed for another client or user at compile time ([#645](https://github.com/udibo/oauth2/issues/645)) ([2bed60c](https://github.com/udibo/oauth2/commit/2bed60c270b0fedb8aa771f8467c8ee77a2ec071))

## [0.111.0](https://github.com/udibo/oauth2/compare/0.110.0...0.111.0) (2026-12-06)

### Features

* **server:** carry an RFC 8693 actor from the code to the access token ([#640](https://github.com/udibo/oauth2/issues/640)) ([cd361aa](https://github.com/udibo/oauth2/commit/cd361aa190294585e338387dcbe67ae95c5f66e1))

## [0.110.0](https://github.com/udibo/oauth2/compare/0.109.0...0.110.0) (2026-12-06)

### ⚠ BREAKING CHANGES

* **identity:** harden passkey ceremonies in both languages (#639)

### Bug Fixes

* **identity:** harden passkey ceremonies in both languages ([#639](https://github.com/udibo/oauth2/issues/639)) ([fecb704](https://github.com/udibo/oauth2/commit/fecb704fdf2e88e14798d5b94ab2a3ca3ba19810)), closes [#456](https://github.com/udibo/oauth2/issues/456) [#443](https://github.com/udibo/oauth2/issues/443) [#457](https://github.com/udibo/oauth2/issues/457) [#443](https://github.com/udibo/oauth2/issues/443) [#456](https://github.com/udibo/oauth2/issues/456) [#431](https://github.com/udibo/oauth2/issues/431)

## [0.109.0](https://github.com/udibo/oauth2/compare/0.108.0...0.109.0) (2026-12-06)

### Features

* **client:** client_secret_post, request timeouts and private-network refusal ([#637](https://github.com/udibo/oauth2/issues/637)) ([e8bc984](https://github.com/udibo/oauth2/commit/e8bc9843d8016258777b7f0218fbeebf3893cd43)), closes [#346](https://github.com/udibo/oauth2/issues/346) [#352](https://github.com/udibo/oauth2/issues/352) [#353](https://github.com/udibo/oauth2/issues/353)

## [0.108.0](https://github.com/udibo/oauth2/compare/0.107.0...0.108.0) (2026-12-06)

### ⚠ BREAKING CHANGES

* **server:** refuse requested scopes outside scopesSupported (#638)

### Bug Fixes

* **server:** refuse requested scopes outside scopesSupported ([#638](https://github.com/udibo/oauth2/issues/638)) ([667040b](https://github.com/udibo/oauth2/commit/667040bf203851a795433d1f221b08902f57e7e7)), closes [#331](https://github.com/udibo/oauth2/issues/331) [#331](https://github.com/udibo/oauth2/issues/331)

## [0.107.0](https://github.com/udibo/oauth2/compare/0.106.1...0.107.0) (2026-12-06)

### Features

* **server:** build the ID token before the store commits the token ([#635](https://github.com/udibo/oauth2/issues/635)) ([f2e8568](https://github.com/udibo/oauth2/commit/f2e8568bea914c7079f35e787c39b5334ea8d010)), closes [#516](https://github.com/udibo/oauth2/issues/516) [#269](https://github.com/udibo/oauth2/issues/269)

## [0.106.1](https://github.com/udibo/oauth2/compare/0.106.0...0.106.1) (2026-12-06)

### Bug Fixes

* **server:** answer POST at the authorization endpoint ([#636](https://github.com/udibo/oauth2/issues/636)) ([d8408b5](https://github.com/udibo/oauth2/commit/d8408b544315e816f01cef2d3e0f6f9e7d9aec8a)), closes [#340](https://github.com/udibo/oauth2/issues/340)

## [0.106.0](https://github.com/udibo/oauth2/compare/0.105.0...0.106.0) (2026-12-06)

### ⚠ BREAKING CHANGES

* **server:** keep an application's error out of fixed-answer endpoints (#634)

### Bug Fixes

* **server:** keep an application's error out of fixed-answer endpoints ([#634](https://github.com/udibo/oauth2/issues/634)) ([8774558](https://github.com/udibo/oauth2/commit/877455865a5124fa35c5174b2e61332746906cc3)), closes [#504](https://github.com/udibo/oauth2/issues/504)

## [0.105.0](https://github.com/udibo/oauth2/compare/0.104.3...0.105.0) (2026-12-06)

### ⚠ BREAKING CHANGES

* **errors:** send only the error headers spec/errors.yaml allows (#633)

### Bug Fixes

* **errors:** send only the error headers spec/errors.yaml allows ([#633](https://github.com/udibo/oauth2/issues/633)) ([ec556cc](https://github.com/udibo/oauth2/commit/ec556cc3e4e674e5077750a7f476ae8e2f3f86e6)), closes [#490](https://github.com/udibo/oauth2/issues/490)

## [0.104.3](https://github.com/udibo/oauth2/compare/0.104.2...0.104.3) (2026-12-06)

### Bug Fixes

* **client:** validate the check endpoint's answer in checkPermissions ([#625](https://github.com/udibo/oauth2/issues/625)) ([7a2f2f5](https://github.com/udibo/oauth2/commit/7a2f2f5d5fc39b11925a57fe51623cd00ffea3b6)), closes [#628](https://github.com/udibo/oauth2/issues/628)

## [0.104.2](https://github.com/udibo/oauth2/compare/0.104.1...0.104.2) (2026-12-06)

### Bug Fixes

* **cli:** CLI review fixes and idp dev hardening ([#600](https://github.com/udibo/oauth2/issues/600)) ([3a67f96](https://github.com/udibo/oauth2/commit/3a67f968fd98ca6368c0459212a401c529a83b61)), closes [#599](https://github.com/udibo/oauth2/issues/599) [#605](https://github.com/udibo/oauth2/issues/605) [#605](https://github.com/udibo/oauth2/issues/605) [#589](https://github.com/udibo/oauth2/issues/589)
* **testing:** refuse foreign origins in localAuthServerFetch and tie password refresh tokens to the refresh grant ([#609](https://github.com/udibo/oauth2/issues/609)) ([43cee2b](https://github.com/udibo/oauth2/commit/43cee2b5f42d811dc0dabf0074d2ba0328b35665))

## [0.104.1](https://github.com/udibo/oauth2/compare/0.104.0...0.104.1) (2026-12-06)

### Bug Fixes

* **typescript:** keep application types and import placement in the codemod ([#539](https://github.com/udibo/oauth2/issues/539)) ([7c09e33](https://github.com/udibo/oauth2/commit/7c09e337f15223bc2f80f8781d23c847f7631c26)), closes [#538](https://github.com/udibo/oauth2/issues/538)

## [0.104.0](https://github.com/udibo/oauth2/compare/0.103.4...0.104.0) (2026-12-06)

### ⚠ BREAKING CHANGES

* **typescript:** see typescript/docs/upgrade-to-the-standard.md; run typescript/codemods/migrate-to-standard.mjs after upgrading.

### Features

* **typescript:** breaking release onto the cross-language standard ([#533](https://github.com/udibo/oauth2/issues/533)) ([a79cf45](https://github.com/udibo/oauth2/commit/a79cf452e17a7b42af8b83485b0424c30371697d)), closes [#499](https://github.com/udibo/oauth2/issues/499)

## [0.103.4](https://github.com/udibo/oauth2/compare/0.103.3...0.103.4) (2026-12-05)

### Bug Fixes

* **bff:** answer callback errors with a fixed description ([#517](https://github.com/udibo/oauth2/issues/517)) ([7c42ad8](https://github.com/udibo/oauth2/commit/7c42ad8d4a20be9ef59bc64fa9b57df17123a859)), closes [#273](https://github.com/udibo/oauth2/issues/273)
* **bff:** default the session cookie to SameSite=Lax ([#522](https://github.com/udibo/oauth2/issues/522)) ([a9ac4c7](https://github.com/udibo/oauth2/commit/a9ac4c7da734a7ce09e3675875a7f74095ea023b)), closes [#273](https://github.com/udibo/oauth2/issues/273) [#432](https://github.com/udibo/oauth2/issues/432)

## [0.103.3](https://github.com/udibo/oauth2/compare/0.103.2...0.103.3) (2026-12-05)

### Bug Fixes

* **client:** refuse ID tokens with the wrong iss, aud or an expired exp ([#515](https://github.com/udibo/oauth2/issues/515)) ([a578b97](https://github.com/udibo/oauth2/commit/a578b97fd3abd3817921622dc2e565e0bd6c3171)), closes [#273](https://github.com/udibo/oauth2/issues/273) [#273](https://github.com/udibo/oauth2/issues/273)

## [0.103.2](https://github.com/udibo/oauth2/compare/0.103.1...0.103.2) (2026-12-05)

### Bug Fixes

* **bff:** answer POST logout with 303 and Rust BFF errors with Problem Details ([#510](https://github.com/udibo/oauth2/issues/510)) ([7c300fd](https://github.com/udibo/oauth2/commit/7c300fd610461f6b4feff31bb74da7964434b30a)), closes [#507](https://github.com/udibo/oauth2/issues/507) [#317](https://github.com/udibo/oauth2/issues/317) [#501](https://github.com/udibo/oauth2/issues/501) [#502](https://github.com/udibo/oauth2/issues/502) [501/#502](https://github.com/501/oauth2/issues/502) [#273](https://github.com/udibo/oauth2/issues/273) [#509](https://github.com/udibo/oauth2/issues/509) [#501](https://github.com/udibo/oauth2/issues/501)

## [0.103.1](https://github.com/udibo/oauth2/compare/0.103.0...0.103.1) (2026-12-05)

### Bug Fixes

* **typescript:** keep every Set-Cookie field in OAuth error responses ([#460](https://github.com/udibo/oauth2/issues/460)) ([51dd98c](https://github.com/udibo/oauth2/commit/51dd98cc7229745c5410ca43d19ee487ce068ff3))

## [0.103.0](https://github.com/udibo/oauth2/compare/0.102.1...0.103.0) (2026-12-05)

### Features

* **typescript:** check that a discovery follower's cancellation keeps the shared load ([#453](https://github.com/udibo/oauth2/issues/453)) ([70e0a75](https://github.com/udibo/oauth2/commit/70e0a7556dbad433cdf6a2fa25309e0ef3757cd9))

## [0.102.1](https://github.com/udibo/oauth2/compare/0.102.0...0.102.1) (2026-12-05)

### Bug Fixes

* **typescript:** check every field replacePending stores ([#445](https://github.com/udibo/oauth2/issues/445)) ([06629ac](https://github.com/udibo/oauth2/commit/06629acf4107783b8eccdb8e59b6306f56d6f9a1)), closes [#311](https://github.com/udibo/oauth2/issues/311)

## [0.102.0](https://github.com/udibo/oauth2/compare/0.101.0...0.102.0) (2026-12-05)

### ⚠ BREAKING CHANGES

* **typescript:** a server built without type arguments is now typed from the services resolve returns instead of any. Services or grants typed for other clients or users than clientService, or a grant whose services resolve does not return, now fail to compile. Write the type arguments out to keep the old unchecked behaviour.

### Code Refactoring

* **typescript:** infer authorization server types from resolve's services ([#439](https://github.com/udibo/oauth2/issues/439)) ([af79617](https://github.com/udibo/oauth2/commit/af79617954bdc33cff9553d3f4183d501cbbe19d))

## [0.101.0](https://github.com/udibo/oauth2/compare/0.100.1...0.101.0) (2026-12-05)

### Features

* **typescript:** run the auth request storage contract through independent handles ([#414](https://github.com/udibo/oauth2/issues/414)) ([bba12df](https://github.com/udibo/oauth2/commit/bba12df48ec29cdd1314d8f9789215970cbc8cf5)), closes [#436](https://github.com/udibo/oauth2/issues/436)

## [0.100.1](https://github.com/udibo/oauth2/compare/0.100.0...0.100.1) (2026-12-05)

### Bug Fixes

* **typescript:** state where each language converts a store's operational error ([#408](https://github.com/udibo/oauth2/issues/408)) ([b3324ce](https://github.com/udibo/oauth2/commit/b3324cebce0b98c37116e9ac493cdb4f5325183b)), closes [#406](https://github.com/udibo/oauth2/issues/406)

## [0.100.0](https://github.com/udibo/oauth2/compare/0.99.2...0.100.0) (2026-12-05)

### Features

* **typescript:** add the discovery cache contract suite ([#409](https://github.com/udibo/oauth2/issues/409)) ([be4a847](https://github.com/udibo/oauth2/commit/be4a847ed94de38c4a81969d704cdb1fb5e99e26))

## [0.99.2](https://github.com/udibo/oauth2/compare/0.99.1...0.99.2) (2026-12-05)

### Bug Fixes

* **typescript:** bring the docs, examples and template in line with the 0.99 design ([#404](https://github.com/udibo/oauth2/issues/404)) ([e18b184](https://github.com/udibo/oauth2/commit/e18b184e59ebd8514a28aa75ffae6c7279a64c12)), closes [#366](https://github.com/udibo/oauth2/issues/366)

## [0.99.1](https://github.com/udibo/oauth2/compare/0.99.0...0.99.1) (2026-12-05)

### Bug Fixes

* **typescript:** finish the remaining design review follow-ups ([#399](https://github.com/udibo/oauth2/issues/399)) ([9c3d709](https://github.com/udibo/oauth2/commit/9c3d709a33a48dba7ac4b2b8b72df55d0d2044a7)), closes [#366](https://github.com/udibo/oauth2/issues/366)

## [0.99.0](https://github.com/udibo/oauth2/compare/0.98.0...0.99.0) (2026-12-05)

### ⚠ BREAKING CHANGES

* **typescript:** user types need id: string; subjectOf throws; AuthRequestStorage must implement take; AbstractScope and OAuth2ClientBase are renamed; the take contract option is atomicTake; servers no longer expose protected clock or resolveContext.

### Code Refactoring

* **typescript:** require a user id and an atomic auth request take ([#395](https://github.com/udibo/oauth2/issues/395)) ([2715673](https://github.com/udibo/oauth2/commit/271567319fe80fdf5fe83cdc8792957d8d8606c6)), closes [#366](https://github.com/udibo/oauth2/issues/366)

## [0.98.0](https://github.com/udibo/oauth2/compare/0.97.0...0.98.0) (2026-12-05)

### ⚠ BREAKING CHANGES

* **typescript:** exchangeCode(code, authorizationCode, token) and exchangeDeviceCode(deviceCode, authorization, token) return CodeExchange; a store failure of 500 or more, thrown or refused, no longer spends the code.

### Code Refactoring

* **typescript:** return a tagged result from the code exchange ([#390](https://github.com/udibo/oauth2/issues/390)) ([ad73f7a](https://github.com/udibo/oauth2/commit/ad73f7a87a503441de04a5962bc0a1d189503f46)), closes [#366](https://github.com/udibo/oauth2/issues/366)

## [0.97.0](https://github.com/udibo/oauth2/compare/0.96.1...0.97.0) (2026-12-05)

### ⚠ BREAKING CHANGES

* **typescript:** grant constructors take no resolve; return the grants' services from the server's resolve. Register grants in the named slots (authorizationCode, deviceCode, refreshToken, clientCredentials, password, tokenExchange, extra). Grant.authenticateClient and Grant.token take the token request and services, and token takes the AuthenticatedClient. server.grants is frozen.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>

### Code Refactoring

* **typescript:** resolve grant services once, in the server ([#385](https://github.com/udibo/oauth2/issues/385)) ([4a33e36](https://github.com/udibo/oauth2/commit/4a33e36b6bbcbce171294097e22aee320909616a)), closes [#366](https://github.com/udibo/oauth2/issues/366)

## [0.96.1](https://github.com/udibo/oauth2/compare/0.96.0...0.96.1) (2026-12-05)

### Bug Fixes

* **typescript:** treat a credential as expired at its expiry instant, by one shared rule ([#375](https://github.com/udibo/oauth2/issues/375)) ([b264f05](https://github.com/udibo/oauth2/commit/b264f0575ef952f538ed42e12a27d502220e8a54)), closes [#307](https://github.com/udibo/oauth2/issues/307) [#366](https://github.com/udibo/oauth2/issues/366) [#366](https://github.com/udibo/oauth2/issues/366)

## [0.96.0](https://github.com/udibo/oauth2/compare/0.95.0...0.96.0) (2026-12-05)

### ⚠ BREAKING CHANGES

* **typescript:** to the TypeScript package (the udibo app is its only
user and will move in one adoption PR).

## Changes

Public API inventory: every export that accepted more than one argument
shape, and what it takes now.

| Export | Before | After |
| --- | --- | --- |
| `AbstractScope.add` / `remove` / `has` / `equals` | `string \|
AbstractScope` | `AbstractScope` |
| `BasicScope.from` / `union` / `intersection` | `string \|
AbstractScope` | `AbstractScope` |
| `ResourceServer.authenticate`, `assertScope` (core and adapters) |
`string \| S` | `S` |
| `protect` / `requireScope` (Hono and Express resource and
authorization servers, BFF) | `string \| S` | `string`, parsed once when
the middleware is built |
| `RequireConditions.scope` / `permission` / `role` / `orgRole` |
`string \| string[]` | `readonly string[]` |
| `RequireConditions.organization` | `true \| string \| { slug }` |
`OrganizationRequirement`: `{ kind: "any" } \| { kind: "is",
organization: OrganizationMatch }` |
| `Authorization.inOrganization` | `string \| { slug }` |
`OrganizationMatch`: `{ kind: "id", id } \| { kind: "slug", slug }` |
| `Authorization` failure result | untagged | `AuthorizationFailure`,
tagged by `kind` |
| `TokenStore.save` | three overloads | `save(token: Token)` for
access-only tokens, plus `saveRefreshToken(token: RefreshToken)`,
matching the Rust trait. Grants use the new `saveIssuedToken` |
| `StaticSigningKeyProvider` constructor | `SigningKey \| SigningKey[]`
| `readonly SigningKey[]` |
| `RotatingSigningKeyProviderOptions.current` | `SigningKey \|
SigningKey[]` | `readonly SigningKey[]` |
| `startDevIdentityProvider` `signingKey` | `SigningKey \| SigningKey[]`
| `signingKeys: readonly SigningKey[]` |
| `ManualClock` constructor, `set` | `number \| Date` | `number` |
| `HonoBffOptions.csrf`, `HonoIdentityOptions.csrf` | `options \| false`
| options with `enabled?: boolean` |
| `HonoBffOptions.rotatedCookieGrace`, `BffClientOptions.csrfHeader` |
`options \| false` | options with `enabled?: boolean` |
| `DirectClientOptions.dpop` | `true \| { key }` | `{ key? }` |
| `HonoBff.proxy`, `redactedRequestTarget`, harness `authorize`,
`AuthorizedRequest.url` | `string \| URL` | `string` |
| `DirectClient.handleAuthorizationCallback`,
`verifyAuthorizationResponseIssuer` | `URL \| URLSearchParams \| string`
| `URLSearchParams` (also covers a `form_post` body) |
| `TokenFlowService` constructor | `(store, { clock })` | `({ store,
clock })`, new `TokenFlowServiceOptions` |
| `MemoryClientService` constructor | `(userService)` | `({ userService
})`, new `MemoryClientServiceOptions` |

Kept on purpose:

- The Hono `authenticate(c: Context | Request)` and Express
`authenticate(req: ExpressRequestLike | Request)` overrides, which must
stay compatible with the base `ResourceServer.authenticate(request)`.
- `DirectClient.fetch(input: RequestInfo | URL, init)`, which keeps the
`fetch` signature.
- `DirectClientOptions.dpop: { key? }` turns DPoP on by presence, as
Rust's `Option<DpopOptions>` does.
- Middleware `protect`/`requireScope` take a scope string, conditions
take string lists, and the core `authenticate`/`assertScope` take a
scope object. The Rust axum adapter should take `&str` the same way.
- Internal `string | Uint8Array` helpers, which are not exported.
- Error constructors keep `(message, options)`, the standard `Error`
shape.
- `MemoryClientService.add(client, secret?, ownerUserId?)`: positional
optional arguments, each with one type.

Safety for untyped callers, each with a test: a string passed to a scope
method throws, malformed `require` conditions (a string instead of a
list, an empty entry, an unknown organization shape) throw when the
middleware is built, a bare key where a key list is expected throws, a
`Date` passed to `ManualClock` throws, a bare `false` for `csrf`,
`rotatedCookieGrace` or `csrfHeader` throws, a callback URL string
throws, and `MemoryTokenStore.save` refuses a refresh token.

A Mythos 5.2 design review (verdict: merge) asked for the follow-ups in
the second commit: the `save`/`saveRefreshToken` split, the string
guards, the callback parameters and the switches that refuse a
non-object.

Docs, examples, templates, `llms-full.txt`, `rust/EXPORTS.md` and the
export map are updated.

## Testing

- `pnpm check` (build, example and template typecheck, lint, format,
tsc, doc lint, doc snippet compile, links, llms, contracts)
- `pnpm test`: 191 files, 6187 passed, 29 skipped
- `pnpm build && pnpm smoke`
- `node scripts/export-map.ts --check` in `rust/`

## Related Issues

### Code Refactoring

* **typescript:** give each public method one argument type and each constructor one options object ([#371](https://github.com/udibo/oauth2/issues/371)) ([3718769](https://github.com/udibo/oauth2/commit/37187695c71f8eadf6e67b9faf5c75a8bb9cb837)), closes [#293](https://github.com/udibo/oauth2/issues/293)

## [0.95.0](https://github.com/udibo/oauth2/compare/0.94.0...0.95.0) (2026-12-05)

### ⚠ BREAKING CHANGES

* **typescript:** split the token service into TokenStore, TokenPolicy and TokenGenerator (#368)

### Code Refactoring

* **typescript:** split the token service into TokenStore, TokenPolicy and TokenGenerator ([#368](https://github.com/udibo/oauth2/issues/368)) ([cf016aa](https://github.com/udibo/oauth2/commit/cf016aa0a1cab5c2f512c69c24d444604c3ab946)), closes [#365](https://github.com/udibo/oauth2/issues/365) [#366](https://github.com/udibo/oauth2/issues/366)

## [0.94.0](https://github.com/udibo/oauth2/compare/0.93.1...0.94.0) (2026-12-05)

### ⚠ BREAKING CHANGES

* **typescript:** tagged scope decisions, device keys and one argument type per store method (#367)

### Code Refactoring

* **typescript:** tagged scope decisions, device keys and one argument type per store method ([#367](https://github.com/udibo/oauth2/issues/367)) ([423389b](https://github.com/udibo/oauth2/commit/423389bba0cf0cd174fb31601b92b6be5800f92e)), closes [#363](https://github.com/udibo/oauth2/issues/363) [#293](https://github.com/udibo/oauth2/issues/293) [#365](https://github.com/udibo/oauth2/issues/365)

## [0.93.1](https://github.com/udibo/oauth2/compare/0.93.0...0.93.1) (2026-12-05)

### Bug Fixes

* **server:** bind DPoP proofs on routes the authorization server protects to the route ([#364](https://github.com/udibo/oauth2/issues/364)) ([1321573](https://github.com/udibo/oauth2/commit/13215737faf992f3617fa3c2a26a963b8ad997e4)), closes [#359](https://github.com/udibo/oauth2/issues/359) [#359](https://github.com/udibo/oauth2/issues/359)

## [0.93.0](https://github.com/udibo/oauth2/compare/0.92.0...0.93.0) (2026-12-04)

### ⚠ BREAKING CHANGES

* **typescript:** OAuth2ClientBase and AbstractScope become interfaces (#361)

### Code Refactoring

* **typescript:** OAuth2ClientBase and AbstractScope become interfaces ([#361](https://github.com/udibo/oauth2/issues/361)) ([42fc88c](https://github.com/udibo/oauth2/commit/42fc88cfb69bc67ffd5ade12465295db430f2c3a)), closes [#292](https://github.com/udibo/oauth2/issues/292)

## [0.92.0](https://github.com/udibo/oauth2/compare/0.91.0...0.92.0) (2026-12-04)

### ⚠ BREAKING CHANGES

* **typescript:** the authorization server holds a resource server instead of extending it (#359)

### Code Refactoring

* **typescript:** the authorization server holds a resource server instead of extending it ([#359](https://github.com/udibo/oauth2/issues/359)) ([ba70d80](https://github.com/udibo/oauth2/commit/ba70d807fa568909a39bca8d0b19dd18b5ae883b)), closes [#292](https://github.com/udibo/oauth2/issues/292)

## [0.91.0](https://github.com/udibo/oauth2/compare/0.90.0...0.91.0) (2026-12-04)

### ⚠ BREAKING CHANGES

* **typescript:** replace abstract token and code services with composable defaults (#357)

### Code Refactoring

* **typescript:** replace abstract token and code services with composable defaults ([#357](https://github.com/udibo/oauth2/issues/357)) ([f1f4eed](https://github.com/udibo/oauth2/commit/f1f4eed48aea6750672f0080a3538a8dd92925d6))

## [0.90.0](https://github.com/udibo/oauth2/compare/0.89.0...0.90.0) (2026-12-04)

### Features

* **conformance:** drive the TypeScript harnesses from the injected clock ([#350](https://github.com/udibo/oauth2/issues/350)) ([0762247](https://github.com/udibo/oauth2/commit/0762247719588a11c66a762cba0b70371d7b7102)), closes [#290](https://github.com/udibo/oauth2/issues/290)

## [0.89.0](https://github.com/udibo/oauth2/compare/0.88.0...0.89.0) (2026-12-04)

### ⚠ BREAKING CHANGES

* grants implement one Grant interface and share functions (#348)
* require the atomic store operations and delete the fallback paths (#344)

### Features

* grants implement one Grant interface and share functions ([#348](https://github.com/udibo/oauth2/issues/348)) ([fc38519](https://github.com/udibo/oauth2/commit/fc385190e6a019e6cff8d47fe1715488747dcfbf)), closes [#292](https://github.com/udibo/oauth2/issues/292) [#291](https://github.com/udibo/oauth2/issues/291) [#344](https://github.com/udibo/oauth2/issues/344) [#345](https://github.com/udibo/oauth2/issues/345)
* require the atomic store operations and delete the fallback paths ([#344](https://github.com/udibo/oauth2/issues/344)) ([a26ffef](https://github.com/udibo/oauth2/commit/a26ffefb3c5675c62a7c67a0a08bb33292b60c3d)), closes [#291](https://github.com/udibo/oauth2/issues/291) [#288](https://github.com/udibo/oauth2/issues/288)

### Bug Fixes

* **conformance:** opt the harness's client credentials and token exchange grants into resource indicators ([#349](https://github.com/udibo/oauth2/issues/349)) ([f74e2ed](https://github.com/udibo/oauth2/commit/f74e2ed06b7b0a75954d241f79cbe7ca44a87997)), closes [#344](https://github.com/udibo/oauth2/issues/344) [#345](https://github.com/udibo/oauth2/issues/345)

## [0.88.0](https://github.com/udibo/oauth2/compare/0.87.0...0.88.0) (2026-12-04)

### ⚠ BREAKING CHANGES

* **errors:** adopt @udibo/http-error 0.13.0 (#336)

### Features

* **errors:** adopt @udibo/http-error 0.13.0 ([#336](https://github.com/udibo/oauth2/issues/336)) ([12a3ced](https://github.com/udibo/oauth2/commit/12a3ced9e426f3bbc704456fb58419bafa7c866e)), closes [udibo/http-error#18](https://github.com/udibo/http-error/issues/18) [udibo/http-error#18](https://github.com/udibo/http-error/issues/18) [#275](https://github.com/udibo/oauth2/issues/275)

## [0.87.0](https://github.com/udibo/oauth2/compare/0.86.1...0.87.0) (2026-12-04)

### ⚠ BREAKING CHANGES

* inject a Clock wherever the package reads the time (#333)

### Features

* **passkeys:** add spec/passkeys.yaml and apply its two rules ([#337](https://github.com/udibo/oauth2/issues/337)) ([24509cc](https://github.com/udibo/oauth2/commit/24509cc96a3e457f49ef26a18a72536da14bf393)), closes [#297](https://github.com/udibo/oauth2/issues/297) [#278](https://github.com/udibo/oauth2/issues/278)
* inject a Clock wherever the package reads the time ([#333](https://github.com/udibo/oauth2/issues/333)) ([8f980c4](https://github.com/udibo/oauth2/commit/8f980c49cbb1ed62d4e1e4108086a424fe0eb5a8)), closes [#290](https://github.com/udibo/oauth2/issues/290) [#293](https://github.com/udibo/oauth2/issues/293)

## [0.86.1](https://github.com/udibo/oauth2/compare/0.86.0...0.86.1) (2026-12-04)

### Bug Fixes

* **skill:** keep versioned guide links valid across the typescript/ move ([#330](https://github.com/udibo/oauth2/issues/330)) ([64e0fef](https://github.com/udibo/oauth2/commit/64e0fef7acaaacde30357a72e25ee2be289ddd9f)), closes [#325](https://github.com/udibo/oauth2/issues/325) [#277](https://github.com/udibo/oauth2/issues/277)

## [0.86.0](https://github.com/udibo/oauth2/compare/0.85.0...0.86.0) (2026-12-04)

### Features

* **cli:** add oidc rotate to replace a signing key and keep the old one as previous ([#272](https://github.com/udibo/oauth2/issues/272)) ([01c268d](https://github.com/udibo/oauth2/commit/01c268d4521d50ebe56af5aa81f07b74169ebf8b)), closes [#256](https://github.com/udibo/oauth2/issues/256)

## [0.85.0](https://github.com/udibo/oauth2/compare/0.84.0...0.85.0) (2026-12-04)

### Features

* **server:** accept JWT and opaque access tokens in one resource-server reader ([#271](https://github.com/udibo/oauth2/issues/271)) ([a091f11](https://github.com/udibo/oauth2/commit/a091f114bc502abdd52d5e4a517681654a81936f)), closes [#257](https://github.com/udibo/oauth2/issues/257)

## [0.84.0](https://github.com/udibo/oauth2/compare/0.83.0...0.84.0) (2026-12-04)

### Features

* **server:** let each client choose its access token algorithm and format ([#270](https://github.com/udibo/oauth2/issues/270)) ([805d397](https://github.com/udibo/oauth2/commit/805d397a8bfdb0656f62b42b4d7eb72751f01b11)), closes [#254](https://github.com/udibo/oauth2/issues/254)

## [0.83.0](https://github.com/udibo/oauth2/compare/0.82.0...0.83.0) (2026-12-04)

### ⚠ BREAKING CHANGES

* **server:** an ID token over 3,900 bytes or a JWT access token over
7,900 bytes is no longer issued; the code exchange returns server_error.
Set maxIdTokenBytes or maxTokenBytes to Infinity to restore the old
behaviour.

### Features

* **server:** refuse to issue tokens over a size budget ([#268](https://github.com/udibo/oauth2/issues/268)) ([a8ab723](https://github.com/udibo/oauth2/commit/a8ab723a4b1bc6414700a7008e82ecec15e7f9f3)), closes [#253](https://github.com/udibo/oauth2/issues/253)

## [0.82.0](https://github.com/udibo/oauth2/compare/0.81.0...0.82.0) (2026-12-04)

### Features

* **server:** sign and verify JWTs with ML-DSA (RFC 9964) ([#267](https://github.com/udibo/oauth2/issues/267)) ([2a1d4e0](https://github.com/udibo/oauth2/commit/2a1d4e0a841d175a32d3081e74974cca5f092945)), closes [#264](https://github.com/udibo/oauth2/issues/264) [#252](https://github.com/udibo/oauth2/issues/252) [#253](https://github.com/udibo/oauth2/issues/253) [#254](https://github.com/udibo/oauth2/issues/254)

## [0.81.0](https://github.com/udibo/oauth2/compare/0.80.0...0.81.0) (2026-12-04)

### Features

* **passkeys:** make the accepted passkey algorithms configurable, including ML-DSA ([#266](https://github.com/udibo/oauth2/issues/266)) ([6069474](https://github.com/udibo/oauth2/commit/6069474a9052a63603abd8a89a6d346be59d1345)), closes [#255](https://github.com/udibo/oauth2/issues/255)

## [0.80.0](https://github.com/udibo/oauth2/compare/0.79.0...0.80.0) (2026-12-04)

### Features

* **hono/bff:** refuse session cookies too large for browsers ([#265](https://github.com/udibo/oauth2/issues/265)) ([4ebd293](https://github.com/udibo/oauth2/commit/4ebd29326682abdd454a78ac318a28da8685ec23)), closes [#263](https://github.com/udibo/oauth2/issues/263)

## [0.79.0](https://github.com/udibo/oauth2/compare/0.78.0...0.79.0) (2026-12-04)

### Features

* **server:** sign ID tokens with RS256 for clients that ask for it ([#264](https://github.com/udibo/oauth2/issues/264)) ([bd3cd14](https://github.com/udibo/oauth2/commit/bd3cd141df71201dcb22d6d2947269efea3fc2bc)), closes [#252](https://github.com/udibo/oauth2/issues/252) [#254](https://github.com/udibo/oauth2/issues/254) [#253](https://github.com/udibo/oauth2/issues/253) [#252](https://github.com/udibo/oauth2/issues/252)

## [0.78.0](https://github.com/udibo/oauth2/compare/0.77.0...0.78.0) (2026-12-03)

### Features

* **cli:** run the OpenID Foundation conformance suite weekly, with an opt-out of PKCE in idp dev ([#244](https://github.com/udibo/oauth2/issues/244)) ([d6bb557](https://github.com/udibo/oauth2/commit/d6bb557c4596015f2521e52b1a77795f14ced378))

### Bug Fixes

* **template:** handle a no-JavaScript sign-in, sign-up and reset POST ([#243](https://github.com/udibo/oauth2/issues/243)) ([7caf6ca](https://github.com/udibo/oauth2/commit/7caf6caeb202fefe5dd821a8d9b6951b2e9499b2)), closes [#205](https://github.com/udibo/oauth2/issues/205) [#206](https://github.com/udibo/oauth2/issues/206)

## [0.77.0](https://github.com/udibo/oauth2/compare/0.76.0...0.77.0) (2026-12-03)

### Features

* **react:** add an ApiKeys account component ([#259](https://github.com/udibo/oauth2/issues/259)) ([5c76720](https://github.com/udibo/oauth2/commit/5c76720b3692217d6040513e58c4b1b85382d806))

## [0.76.0](https://github.com/udibo/oauth2/compare/0.75.0...0.76.0) (2026-12-03)

### Features

* token exchange act reporting and DPoP (RFC 9449) for servers, readers and DirectClient ([#249](https://github.com/udibo/oauth2/issues/249)) ([21319c6](https://github.com/udibo/oauth2/commit/21319c6ad8e4dd31addf8e86a6601fc737893fe9))

## [0.75.0](https://github.com/udibo/oauth2/compare/0.74.0...0.75.0) (2026-12-03)

### ⚠ BREAKING CHANGES

* **testing:** runDeviceAuthorizationServiceContractTests now fails a device store whose approve, racing a revoke of the same authorization, brings back the record the revoke removed. The interface already forbade re-creating a missing record. Make approve one conditional update on a pending, unexpired row that changes nothing when the row is gone.

### Bug Fixes

* **testing:** race device approvals against the single-use claim ([#250](https://github.com/udibo/oauth2/issues/250)) ([b17c199](https://github.com/udibo/oauth2/commit/b17c1996e2a505bb9c4e8b90e75913eb70375c34))

## [0.74.0](https://github.com/udibo/oauth2/compare/0.73.0...0.74.0) (2026-12-03)

### ⚠ BREAKING CHANGES

* **testing:** runDeviceAuthorizationServiceContractTests now fails a device store whose revoke answers true to more than one of 8 concurrent callers holding separate copies of one authorization, or whose approve lets more than one of 8 concurrent approvals succeed. The interface already required both to be atomic, and MemoryDeviceAuthorizationService passes unchanged. Make revoke an atomic compare-and-delete, such as a DELETE ... WHERE device_code = $1 whose affected-row count is the answer, and approve a conditional update on a pending, unexpired row.

### Bug Fixes

* **testing:** race device-store claims through separate record copies ([#247](https://github.com/udibo/oauth2/issues/247)) ([69c0b0f](https://github.com/udibo/oauth2/commit/69c0b0f978c5d10345a3e232a0d567b6833e713f))
* **bff:** replace the session an earlier parallel sign-in opened ([#248](https://github.com/udibo/oauth2/issues/248)) ([313e39e](https://github.com/udibo/oauth2/commit/313e39edde2e04187b5efc469cd813ef8703dbb2))

## [0.73.0](https://github.com/udibo/oauth2/compare/0.72.1...0.73.0) (2026-12-03)

### Features

* **server:** accept POSTed authorization requests and refuse request objects ([#245](https://github.com/udibo/oauth2/issues/245)) ([b8675dd](https://github.com/udibo/oauth2/commit/b8675ddb3003f3421166bf6892a83b2b98f7475e)), closes [#244](https://github.com/udibo/oauth2/issues/244)
* **server:** add the token exchange grant (RFC 8693) ([#246](https://github.com/udibo/oauth2/issues/246)) ([c4866f1](https://github.com/udibo/oauth2/commit/c4866f1ffc2d1abec017914faec3167b5be892b7))

## [0.72.1](https://github.com/udibo/oauth2/compare/0.72.0...0.72.1) (2026-12-02)

### Bug Fixes

* **server:** refresh the bundled Public Suffix List ([#241](https://github.com/udibo/oauth2/issues/241)) ([8a99d11](https://github.com/udibo/oauth2/commit/8a99d111bb745d682c129ec11e19e3e34c8cd4aa)), closes [#239](https://github.com/udibo/oauth2/issues/239) [#240](https://github.com/udibo/oauth2/issues/240) [#240](https://github.com/udibo/oauth2/issues/240)

## [0.72.0](https://github.com/udibo/oauth2/compare/0.71.1...0.72.0) (2026-12-02)

### ⚠ BREAKING CHANGES

* **identity:** pbkdf2Verifier declines (reads as a wrong password) a stored hash over 2,048 characters, with a checksum over 64 bytes or a salt over 1,024 bytes, or whose iterations times digest-sized checksum blocks exceed 1,000,000; truncate a longer checksum to the digest length before import. The dev IdP no longer treats a DNS name starting with "127." as loopback.

### Bug Fixes

* **identity:** bound what a PBKDF2 hash costs to check and parse dev IdP loopback hosts ([#238](https://github.com/udibo/oauth2/issues/238)) ([33a6972](https://github.com/udibo/oauth2/commit/33a697261000593735cad0cf2f8208b952021e55))

## [0.71.1](https://github.com/udibo/oauth2/compare/0.71.0...0.71.1) (2026-12-02)

### Bug Fixes

* **identity:** flatten provider text in external sign-in errors and use PKCE with GitHub ([#237](https://github.com/udibo/oauth2/issues/237)) ([76cf9d8](https://github.com/udibo/oauth2/commit/76cf9d8ec98113844e42a5965871d88fa5f91794))

## [0.71.0](https://github.com/udibo/oauth2/compare/0.70.0...0.71.0) (2026-12-02)

### ⚠ BREAKING CHANGES

* **bff:** HonoBff.attachToken no longer replaces an inbound `Authorization: Bearer` header with the session's access token; the inbound token reaches the downstream guard. honoIdentityRoutes refuses an http Origin for routes served over https when the browser sends no Sec-Fetch-Site.

### Bug Fixes

* **bff:** keep an inbound bearer in attachToken and compare the identity routes' full origin ([#236](https://github.com/udibo/oauth2/issues/236)) ([9695bd2](https://github.com/udibo/oauth2/commit/9695bd21a840345baf833a628b4329ba941f7f4f))

## [0.70.0](https://github.com/udibo/oauth2/compare/0.69.0...0.70.0) (2026-12-02)

### ⚠ BREAKING CHANGES

* **server:** An authorization request without redirect_uri is refused for a client that registers more than one redirect URI; previously it used the first literal registration. A redirect URI pattern no longer matches when its `*` would stand for nothing, or when the requested host ends in `.`.

### Bug Fixes

* **server:** require redirect_uri with several registrations and tighten pattern matches ([#235](https://github.com/udibo/oauth2/issues/235)) ([d7d623e](https://github.com/udibo/oauth2/commit/d7d623e54e7520789fc75c786c5476423466279b))

## [0.69.0](https://github.com/udibo/oauth2/compare/0.68.0...0.69.0) (2026-12-02)

### ⚠ BREAKING CHANGES

* **server:** JWKS discovery requires the metadata issuer to equal the configured issuer exactly. A discovered jwks_uri that is not a URL, or is not https for an https issuer, is refused. An introspection or JWKS endpoint that redirects is an error. A non-boolean `active` in an introspection response is treated as inactive. A non-finite `exp` in an introspection response is refused.

### Bug Fixes

* **server:** harden the introspection and JWKS token readers ([#234](https://github.com/udibo/oauth2/issues/234)) ([557994a](https://github.com/udibo/oauth2/commit/557994ae856e7d7457c147a9907e71395c3a8b44))

## [0.68.0](https://github.com/udibo/oauth2/compare/0.67.1...0.68.0) (2026-12-02)

### Features

* **server:** revoke every token issued to a user with revokeByUser ([#233](https://github.com/udibo/oauth2/issues/233)) ([9083ef1](https://github.com/udibo/oauth2/commit/9083ef10eb38470617bba7204c1d5ad2df158778))

## [0.67.1](https://github.com/udibo/oauth2/compare/0.67.0...0.67.1) (2026-12-02)

### Bug Fixes

* **server:** verify an end_session id_token_hint's issuer, type and key id ([#232](https://github.com/udibo/oauth2/issues/232)) ([608d36a](https://github.com/udibo/oauth2/commit/608d36a0047cd9a863d65e465bf154e4fee977c0))

## [0.67.0](https://github.com/udibo/oauth2/compare/0.66.0...0.67.0) (2026-12-02)

### ⚠ BREAKING CHANGES

* **identity:** IdentityUserStore.replaceCredential receives a fourth
binding argument. A store that keeps imported hashes must compare
binding.legacyCredential in the same write as the native credential, and the
contract suite fails until it does.

### Bug Fixes

* **identity:** bind imported-password upgrades to the verified imported hash ([#231](https://github.com/udibo/oauth2/issues/231)) ([92f901d](https://github.com/udibo/oauth2/commit/92f901d652c58f1c225ee88d7233f63fa715f271))
* **server:** revoke the successor when revocation loses a race to rotation ([#230](https://github.com/udibo/oauth2/issues/230)) ([d4b1d62](https://github.com/udibo/oauth2/commit/d4b1d62999f44e7f01c33d60e8788406d85cadcd))

## [0.66.0](https://github.com/udibo/oauth2/compare/0.65.0...0.66.0) (2026-12-02)

### Features

* **identity:** mail recovery credentials to the address the store holds ([#229](https://github.com/udibo/oauth2/issues/229)) ([eeb5be2](https://github.com/udibo/oauth2/commit/eeb5be28e68c70349859ed5a1619d966e6d2e1d7))

## [0.65.0](https://github.com/udibo/oauth2/compare/0.64.0...0.65.0) (2026-12-02)

### ⚠ BREAKING CHANGES

* **bff:** an AuthRequestStorage must return replacesSession exactly as
stored, and runAuthRequestStorageContractTests checks it. The field is a
session credential: keep it in memory or a sealed cookie, or encrypt it at
rest, and never log it.

### Bug Fixes

* **bff:** end the session held at sign-in start when the callback replaces it ([#228](https://github.com/udibo/oauth2/issues/228)) ([999fcfd](https://github.com/udibo/oauth2/commit/999fcfd23ff85fb1871c04e52c1709253e30cb86))

## [0.64.0](https://github.com/udibo/oauth2/compare/0.63.0...0.64.0) (2026-12-02)

### ⚠ BREAKING CHANGES

* **identity:** Without normalizeIdentifier, the signin: rate-limit key is now the trimmed identifier lower-cased, so identifiers that differ only by case share one window, and a successful sign-in under any of them resets it. A store that holds such identifiers as separate accounts should set normalizeIdentifier to a case-preserving form.

### Bug Fixes

* **identity:** share one sign-in throttle window across identifier casings ([#227](https://github.com/udibo/oauth2/issues/227)) ([b65fc2c](https://github.com/udibo/oauth2/commit/b65fc2cfc2d0c960b632d92aa9451b89757a32fa))

## [0.63.0](https://github.com/udibo/oauth2/compare/0.62.1...0.63.0) (2026-12-02)

### ⚠ BREAKING CHANGES

* **server:** Authorization.inOrganization(string) and require({ organization: string }) match the org_id claim only. Pass { slug: "acme" } to match a slug. AuthorizationFailure.required can now be { slug }.

### Bug Fixes

* **server:** match organization conditions by id unless a slug is named ([#226](https://github.com/udibo/oauth2/issues/226)) ([5d5174e](https://github.com/udibo/oauth2/commit/5d5174e6b79005f562e610a6e985d328302eb20b))

## [0.62.1](https://github.com/udibo/oauth2/compare/0.62.0...0.62.1) (2026-12-02)

### Bug Fixes

* **template:** end app sessions and tokens on password reset ([#223](https://github.com/udibo/oauth2/issues/223)) ([d5f91e3](https://github.com/udibo/oauth2/commit/d5f91e320213dd651d8eec1b9a68b8fc9a1826f2))

## [0.62.0](https://github.com/udibo/oauth2/compare/0.61.0...0.62.0) (2026-12-02)

### ⚠ BREAKING CHANGES

* **testing:** make store contracts catch non-atomic single-use claims (#222)

### Bug Fixes

* **testing:** make store contracts catch non-atomic single-use claims ([#222](https://github.com/udibo/oauth2/issues/222)) ([baf44de](https://github.com/udibo/oauth2/commit/baf44de1dd17b0166dfe015d266dc65480a89e9f))

## [0.61.0](https://github.com/udibo/oauth2/compare/0.60.0...0.61.0) (2026-12-02)

### ⚠ BREAKING CHANGES

* **server:** `/authorize` answers `400 invalid_request` to a
repeated `response_type`, `client_id`, `redirect_uri`, `state`, `scope`,
`code_challenge`, `code_challenge_method` or `nonce` instead of using
the first value. The Hono adapters answer `400 invalid_request` to a
request whose URL names another host than its `Host` header, such as an
absolute-form request target, an in-process `app.request()` that sets a
`Host` header different from its URL, or a middleware that rebuilds the
request with a public URL and leaves the original `Host`; under
`@hono/node-server` they also refuse an absolute-form target sent with
no `Host` header. The end-session redirect and 204 now carry
`Cache-Control: no-store`. The discovery documents are sent with
`Cache-Control: no-store` unless `discoveryCacheControl` is set, and the
authorize redirects with `Cache-Control: no-store`.

### Features

* **server:** pin request authority, authorize caching and discovery seams ([#221](https://github.com/udibo/oauth2/issues/221)) ([f861e81](https://github.com/udibo/oauth2/commit/f861e81cf3608c7f38bacf65730633db0553a13e)), closes [#180](https://github.com/udibo/oauth2/issues/180) [#217](https://github.com/udibo/oauth2/issues/217) [#159](https://github.com/udibo/oauth2/issues/159) [#171](https://github.com/udibo/oauth2/issues/171) [#180](https://github.com/udibo/oauth2/issues/180)

## [0.60.0](https://github.com/udibo/oauth2/compare/0.59.0...0.60.0) (2026-12-02)

### ⚠ BREAKING CHANGES

* **server:** `unauthorized_client` now answers 400 instead of 401,
including the authorization endpoint's direct answer for an unregistered
`redirect_uri`. `AuthorizationCodeGrant` and `RefreshTokenGrant` throw
`InvalidGrantError` (400 `invalid_grant`) instead of
`InvalidClientError` (401 `invalid_client`) for a code or refresh token
issued to another client; callers that catch `InvalidClientError` from
`token()` for that case catch `InvalidGrantError` instead. With
`resourceIndicators`, a token revoked between its save and the read-back
answers `invalid_grant` instead of `server_error`. The metadata omits
`device_authorization_endpoint` unless a device grant is registered or
`deviceAuthorizationEndpoint` is set. A denied device code answers 400
instead of 401. `DeviceAuthorizationGrant` now calls
`tokenService.acceptedScope` before issuing, so a refusing policy
answers `invalid_scope` and a narrowing one narrows the device's token;
a policy that widens the approved scope, or returns any scope for an
approval that named none, also answers `invalid_scope`.

### Bug Fixes

* **server:** answer token endpoint refusals with the RFC 6749 codes ([#217](https://github.com/udibo/oauth2/issues/217)) ([1df3614](https://github.com/udibo/oauth2/commit/1df36140874bc8fe0f958a10bb3446c6a3b2c945)), closes [#172](https://github.com/udibo/oauth2/issues/172) [#173](https://github.com/udibo/oauth2/issues/173) [#174](https://github.com/udibo/oauth2/issues/174) [#179](https://github.com/udibo/oauth2/issues/179) [#201](https://github.com/udibo/oauth2/issues/201) [#202](https://github.com/udibo/oauth2/issues/202)

## [0.59.0](https://github.com/udibo/oauth2/compare/0.58.1...0.59.0) (2026-12-02)

### ⚠ BREAKING CHANGES

* **client:** `DirectClient` refuses an endpoint URL, `issuer` or
`login({ origin })` that is not `https:` (plain `http:` is accepted for
`localhost`, `*.localhost`, `127.0.0.0/8` and `[::1]`, or on any host
with `allowInsecureEndpoints: true`, for development and CI only): the
constructor throws a `TypeError` for a configured endpoint or issuer,
`login` rejects with a `TypeError` for an origin, and discovery fails
with a `ServerError` on a document that names one. `HonoBff` throws at
construction for an `extraParams` or `forwardedParams` name with a
character other than letters, digits, `_` and `-`.
`handleAuthorizationCallback` returns `/` for a stored `returnTo` that
is not an in-app path, and `<RequireAuth>` and `<OAuth2Callback>` use
`/` for one. `DirectClient.login({ extraParams })` rejects with a
`TypeError` for `response_type`, `client_id`, `redirect_uri`, `state`,
`code_challenge`, `code_challenge_method`, `scope`, `nonce`, `request`
or `request_uri` in any letter case, and for any name with a character
other than letters, digits, `_` and `-`; those owned names are also
dropped from the configured authorization endpoint's query string. Pass
`scope` and `redirectUri` through their own options.
`useAuthorization()` behind a `DirectClient` takes `permissions`,
`roles` and `org_roles` from UserInfo once it answers, so a claim
carried only by the ID token no longer counts, and every check is
`false` until UserInfo answers. `useOAuth2().user` is `null` after a new
sign-in until that session's claims load.

### Features

* **client:** default authorization params, UserInfo-backed useAuthorization, renew floor ([#216](https://github.com/udibo/oauth2/issues/216)) ([9852b1a](https://github.com/udibo/oauth2/commit/9852b1a84bd6900c9a5d47ab08fe281a2b318232)), closes [#189](https://github.com/udibo/oauth2/issues/189) [#161](https://github.com/udibo/oauth2/issues/161) [#148](https://github.com/udibo/oauth2/issues/148)

## [0.58.1](https://github.com/udibo/oauth2/compare/0.58.0...0.58.1) (2026-11-29)

### Bug Fixes

* **server:** refresh the bundled Public Suffix List ([#213](https://github.com/udibo/oauth2/issues/213)) ([7bfec2c](https://github.com/udibo/oauth2/commit/7bfec2c82032c0d55bc5904e95bdc0e49bf42c33)), closes [#3661](https://github.com/udibo/oauth2/issues/3661) [#3202](https://github.com/udibo/oauth2/issues/3202) [#3202](https://github.com/udibo/oauth2/issues/3202) [#3433](https://github.com/udibo/oauth2/issues/3433) [#3433](https://github.com/udibo/oauth2/issues/3433) [#3433](https://github.com/udibo/oauth2/issues/3433) [#3429](https://github.com/udibo/oauth2/issues/3429) [#3070](https://github.com/udibo/oauth2/issues/3070) [#3070](https://github.com/udibo/oauth2/issues/3070) [#58](https://github.com/udibo/oauth2/issues/58)

## [0.58.0](https://github.com/udibo/oauth2/compare/0.57.0...0.58.0) (2026-11-29)

### ⚠ BREAKING CHANGES

* bind cookie-store keys to a keyContext and keep an active lock's end (#214)

### Features

* bind cookie-store keys to a keyContext and keep an active lock's end ([#214](https://github.com/udibo/oauth2/issues/214)) ([14f8d93](https://github.com/udibo/oauth2/commit/14f8d933a15ef7f6ec82d7b98cb5d1cab14d4a77)), closes [#191](https://github.com/udibo/oauth2/issues/191) [#151](https://github.com/udibo/oauth2/issues/151)

## [0.57.0](https://github.com/udibo/oauth2/compare/0.56.0...0.57.0) (2026-11-29)

### Features

* **cli:** serve RP-initiated logout and CORS from idp dev ([#215](https://github.com/udibo/oauth2/issues/215)) ([ea1cca0](https://github.com/udibo/oauth2/commit/ea1cca0f8159c9e891ebac8b3c5e55b6c2573d0e)), closes [#177](https://github.com/udibo/oauth2/issues/177) [#190](https://github.com/udibo/oauth2/issues/190) [#177](https://github.com/udibo/oauth2/issues/177) [#190](https://github.com/udibo/oauth2/issues/190)

## [0.56.0](https://github.com/udibo/oauth2/compare/0.55.3...0.56.0) (2026-11-29)

### Features

* **testing:** filter the fake's member-roles by permission keys ([#212](https://github.com/udibo/oauth2/issues/212)) ([41d8dc1](https://github.com/udibo/oauth2/commit/41d8dc130f0c74451897f0f8460d8bedc95c56bc))

## [0.55.3](https://github.com/udibo/oauth2/compare/0.55.2...0.55.3) (2026-11-21)

### Bug Fixes

* **skill:** keep the local provider command runnable in the marketplace ([#211](https://github.com/udibo/oauth2/issues/211)) ([5d17b9a](https://github.com/udibo/oauth2/commit/5d17b9a3bfaab39d598f3dd356baab289d597912))

## [0.55.2](https://github.com/udibo/oauth2/compare/0.55.1...0.55.2) (2026-11-21)

### Bug Fixes

* **skill:** run the installed CLI from the app workspace ([#210](https://github.com/udibo/oauth2/issues/210)) ([2414f9d](https://github.com/udibo/oauth2/commit/2414f9da2363177b58cf7cc18df8235df5240f14))

## [0.55.1](https://github.com/udibo/oauth2/compare/0.55.0...0.55.1) (2026-11-18)

### Bug Fixes

* **react:** post auth forms when no method is given ([#205](https://github.com/udibo/oauth2/issues/205)) ([4ec1926](https://github.com/udibo/oauth2/commit/4ec192682f225ffd042332693acac3e8bcc727db))

## [0.55.0](https://github.com/udibo/oauth2/compare/0.54.0...0.55.0) (2026-11-18)

### Features

* **react:** add session list, linked accounts and change-password components ([#204](https://github.com/udibo/oauth2/issues/204)) ([6e4c065](https://github.com/udibo/oauth2/commit/6e4c065e401452355aa1e0b31fd2abded3ad43de))

## [0.54.0](https://github.com/udibo/oauth2/compare/0.53.0...0.54.0) (2026-11-12)

### Features

* **identity:** let a legacy verifier report a password it did not check ([#200](https://github.com/udibo/oauth2/issues/200)) ([724cc26](https://github.com/udibo/oauth2/commit/724cc26daf6afb59483536a856987e730ccb38ac)), closes [#195](https://github.com/udibo/oauth2/issues/195)

## [0.53.0](https://github.com/udibo/oauth2/compare/0.52.0...0.53.0) (2026-11-11)

### Features

* **identity:** resolve an unknown identifier at sign-in ([#197](https://github.com/udibo/oauth2/issues/197)) ([b73e107](https://github.com/udibo/oauth2/commit/b73e1072e531df36669507ea504c7412785c0c5a)), closes [#signInUnknownIdentifier](https://github.com/udibo/oauth2/issues/signInUnknownIdentifier) [#bindResolvedUser](https://github.com/udibo/oauth2/issues/bindResolvedUser) [#completeSignIn](https://github.com/udibo/oauth2/issues/completeSignIn) [#completeSignIn](https://github.com/udibo/oauth2/issues/completeSignIn) [#195](https://github.com/udibo/oauth2/issues/195) [#196](https://github.com/udibo/oauth2/issues/196)

## [0.52.0](https://github.com/udibo/oauth2/compare/0.51.0...0.52.0) (2026-11-10)

### Features

* **server:** bind code-flow and refresh tokens to one resource ([#193](https://github.com/udibo/oauth2/issues/193)) ([1cb1c7f](https://github.com/udibo/oauth2/commit/1cb1c7f8e7d18697176ca00481ebe20517534e30))

## [0.51.0](https://github.com/udibo/oauth2/compare/0.50.0...0.51.0) (2026-11-09)

### Features

* **identity:** check sign-in link bindings at consumption ([#188](https://github.com/udibo/oauth2/issues/188)) ([53a3916](https://github.com/udibo/oauth2/commit/53a39167da80f3771ca945c042c08aacdee883d5))

## [0.50.0](https://github.com/udibo/oauth2/compare/0.49.0...0.50.0) (2026-11-08)

### Features

* **identity:** bind sign-in links to the requesting browser ([#185](https://github.com/udibo/oauth2/issues/185)) ([4dce859](https://github.com/udibo/oauth2/commit/4dce859b3f737a9f130baf9e9dd2eac77e5cb9ec))

## [0.49.0](https://github.com/udibo/oauth2/compare/0.48.0...0.49.0) (2026-11-08)

### ⚠ BREAKING CHANGES

* **identity:** `IdentityService.verifyEmail` takes `{ token,
sessionUserId }` and `VerifyEmailResult` adds `sign-in-required` and
`wrong-account`. `honoIdentityRoutes` mounts `/email/verify` only with a
`sessionUserId` reader and answers those outcomes with `401
sign_in_required` and `403 wrong_account`.

Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>

### Bug Fixes

* **identity:** require the subject's session to verify email ([#184](https://github.com/udibo/oauth2/issues/184)) ([ab1d5af](https://github.com/udibo/oauth2/commit/ab1d5af7fcdc8fb938a507b22c0e83c994ae4341))

## [0.48.0](https://github.com/udibo/oauth2/compare/0.47.0...0.48.0) (2026-11-08)

### ⚠ BREAKING CHANGES

* `DeviceAuthorizationServiceInterface.approve` and
`deny` must now reject an authorization that is no longer pending: one
that was claimed, already approved or denied, or has expired.
`MemoryDeviceAuthorizationService` throws for such a record, and
`runDeviceAuthorizationServiceContractTests` fails a store that still
approves or denies one. To withdraw an approval before the device claims
it, call `revoke`.

### Features

* make device claims, flow-token replacement and lockout locks atomic ([#183](https://github.com/udibo/oauth2/issues/183)) ([2d613c7](https://github.com/udibo/oauth2/commit/2d613c726dd2421ea2134bbedaba33338161be85)), closes [#182](https://github.com/udibo/oauth2/issues/182)

## [0.47.0](https://github.com/udibo/oauth2/compare/0.46.0...0.47.0) (2026-11-07)

### Features

* **identity:** count lockout attempts before the password check ([#182](https://github.com/udibo/oauth2/issues/182)) ([91850a7](https://github.com/udibo/oauth2/commit/91850a774ee7a51c8e934ac01beb65b73721effe))

### Bug Fixes

* **client:** keep shared-storage sessions and stale claims consistent ([#181](https://github.com/udibo/oauth2/issues/181)) ([7442158](https://github.com/udibo/oauth2/commit/7442158ac1b0987a8a65741a7b3cced962a16c05))

## [0.46.0](https://github.com/udibo/oauth2/compare/0.45.1...0.46.0) (2026-11-05)

### Features

* **idp:** issue JWT access tokens with a per-client audience ([#178](https://github.com/udibo/oauth2/issues/178)) ([30609ca](https://github.com/udibo/oauth2/commit/30609cae72afab4ded194727c8b917412ad727a2)), closes [#176](https://github.com/udibo/oauth2/issues/176)

## [0.45.1](https://github.com/udibo/oauth2/compare/0.45.0...0.45.1) (2026-11-04)

### Bug Fixes

* **server:** ask for consent on an authorize request without scope ([#175](https://github.com/udibo/oauth2/issues/175)) ([c8e6085](https://github.com/udibo/oauth2/commit/c8e60854123bc520ca705e4fe64dc76ac6235043))

## [0.45.0](https://github.com/udibo/oauth2/compare/0.44.0...0.45.0) (2026-11-04)

### Features

* **express:** add Express adapters for the authorization and resource servers ([#170](https://github.com/udibo/oauth2/issues/170)) ([49bdcd8](https://github.com/udibo/oauth2/commit/49bdcd89a9bc2468dfebea518310182e336123c0)), closes [#169](https://github.com/udibo/oauth2/issues/169)

## [0.44.0](https://github.com/udibo/oauth2/compare/0.43.0...0.44.0) (2026-11-04)

### ⚠ BREAKING CHANGES

* **identity:** `resetPassword`, `consumeSignInLink` and
`unlockAccount` now refuse a mailed token, as `null` / `invalid` with
the token left unspent, unless `IdentityUserStore.findByEmail` still
returns the token's user for the address the token was mailed to. Every
reset, sign-in-link and unlock token now records that address in
`data.email` when it is minted. Sign-in-link and unlock tokens minted by
an earlier version carry no address and are still accepted on subject
alone until they expire (at most one TTL, 1 hour by default). Migration:
pass `requestAccountUnlock` an address that your `findByEmail` resolves
to that user, and make `findByEmail` normalize the way your writes do
(trim, lowercase), so links requested with different casing keep
working.

Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>

### Bug Fixes

* **identity:** bind mailed links to the address they were sent to ([#168](https://github.com/udibo/oauth2/issues/168)) ([03c2486](https://github.com/udibo/oauth2/commit/03c248618b874cd7febf55ac1d0fe45a1633039c))

## [0.43.0](https://github.com/udibo/oauth2/compare/0.42.0...0.43.0) (2026-11-01)

### Features

* **identity:** add passkeys as a first and second factor ([#167](https://github.com/udibo/oauth2/issues/167)) ([67062dc](https://github.com/udibo/oauth2/commit/67062dc8af89d81eacdf0468704d7f9a2315128c))

## [0.42.0](https://github.com/udibo/oauth2/compare/0.41.0...0.42.0) (2026-11-01)

### Features

* **server:** bind machine tokens to one resource ([#166](https://github.com/udibo/oauth2/issues/166)) ([2efb380](https://github.com/udibo/oauth2/commit/2efb38013527c59376bf293b098af1359e45045b))

## [0.41.0](https://github.com/udibo/oauth2/compare/0.40.1...0.41.0) (2026-10-28)

### ⚠ BREAKING CHANGES

* **hono:** `requestLogger()` writes one line per request, `-->
METHOD target STATUS Nms`, when the response is ready, instead of a
`<--` request line followed by a `-->` response line. Requests the app
dispatches to itself while handling another are folded into the outer
request's line in brackets. Anything that parses `<--` lines must read
the `-->` line instead, which carries the same method and redacted
target plus the status and duration.

### Features

* **hono:** log each request as one line ([#163](https://github.com/udibo/oauth2/issues/163)) ([5da00c1](https://github.com/udibo/oauth2/commit/5da00c13d3cbd4308a1de7239b1245a3cace2acf))

## [0.40.1](https://github.com/udibo/oauth2/compare/0.40.0...0.40.1) (2026-10-25)

### Bug Fixes

* **templates:** redact query values in starter request logs ([#165](https://github.com/udibo/oauth2/issues/165)) ([b7fd93f](https://github.com/udibo/oauth2/commit/b7fd93f726cfaf7bcd8fe70051329a32bdb25169)), closes [#164](https://github.com/udibo/oauth2/issues/164)

## [0.40.0](https://github.com/udibo/oauth2/compare/0.39.0...0.40.0) (2026-10-23)

### ⚠ BREAKING CHANGES

* **identity:** runOtpStoreContractTests now fails an OtpStore whose
consume leaves the pair's older codes active. Migration: in consume,
when the claim succeeds, deactivate every other active record for the
claimed record's (email, purpose) whose createdAt is no later than its
own, in the same statement (the passwordless guide has a PostgreSQL
example). Leave newer records and other pairs alone, and change nothing
when the claim fails. A store that keeps one active code per (email,
purpose) already satisfies this; register it with oneActiveCode: true.

Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>

### Bug Fixes

* **identity:** retire older codes when a one-time code is consumed ([#162](https://github.com/udibo/oauth2/issues/162)) ([f98d0d2](https://github.com/udibo/oauth2/commit/f98d0d29d7130fdcacf685e6d193467e7a954b2f)), closes [udibo/oauth2#160](https://github.com/udibo/oauth2/issues/160)

## [0.39.0](https://github.com/udibo/oauth2/compare/0.38.0...0.39.0) (2026-10-23)

### Features

* **testing:** let store contract suites take app ids ([#160](https://github.com/udibo/oauth2/issues/160)) ([932fb47](https://github.com/udibo/oauth2/commit/932fb475cce1bf117528ad9da7915a18ec3959a7))

## [0.38.0](https://github.com/udibo/oauth2/compare/0.37.0...0.38.0) (2026-10-22)

### Features

* **identity:** make password reset atomic through an optional store capability ([#158](https://github.com/udibo/oauth2/issues/158)) ([67b8375](https://github.com/udibo/oauth2/commit/67b83754483c691706d2a0d4ec2e6e43291884b1)), closes [#50](https://github.com/udibo/oauth2/issues/50) [#50](https://github.com/udibo/oauth2/issues/50)

## [0.37.0](https://github.com/udibo/oauth2/compare/0.36.0...0.37.0) (2026-10-21)

### ⚠ BREAKING CHANGES

* **server:** `TokenServiceInterface.revokeCode` takes a third
argument, `codeVerifierHash`, and `runTokenServiceContractTests` and
`runCodeExchangeContractTests` now fail a store that ignores it.
Migration: persist `Token.codeVerifierHash` with the code in `save` and
`exchangeCode`, for example as a nullable column beside the code hash.
In `revokeCode`, when `codeVerifierHash` is given, revoke only the
code's tokens saved with that same value, after the client check. A
token saved without one never matches. Or pass
`revokeCodeChecksVerifier: false` to register an ignored case instead.
Tokens issued before the upgrade carry no hash: a replay by a client
that authenticates with its secret still revokes them, but a replay by a
public client, or by any client under `requireClientAuthentication:
false`, no longer does, so those tokens stay live until they expire. A
public client's replay that sends no `code_verifier` now revokes
nothing, and a code issued to such a client without PKCE can no longer
be revoked by a replay. Direct callers of `grant.token()` and subclasses
that override `getAuthenticatedClient` (for example for
`client_assertion`) must pass the client resolved from the same request.
A confidential client that authenticates without a `client_secret` now
needs the `code_verifier` for its replay to revoke.

### Bug Fixes

* **server:** gate code-replay revocation on the pkce verifier ([#154](https://github.com/udibo/oauth2/issues/154)) ([bbbf2d6](https://github.com/udibo/oauth2/commit/bbbf2d6e3f8571f934a387673d78295b9f94fa44)), closes [#149](https://github.com/udibo/oauth2/issues/149)

## [0.36.0](https://github.com/udibo/oauth2/compare/0.35.0...0.36.0) (2026-10-21)

### ⚠ BREAKING CHANGES

* **testing:** `runTokenServiceContractTests` now fails a token store
whose `revokeCode(code, client)` revokes only the tokens saved with the
code. A refresh token rotated from them carries no code, so a replayed
code left the rotated session live. Migration: in `revokeCode`, also
revoke every live member of the rotation families of the code's tokens,
as `revokeFamily` does, after the client check.

Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>

### Bug Fixes

* **testing:** revoke a replayed code's rotation families ([#152](https://github.com/udibo/oauth2/issues/152)) ([0739f64](https://github.com/udibo/oauth2/commit/0739f6491905d840d853ea6ffa86a411c4231dc3)), closes [#150](https://github.com/udibo/oauth2/issues/150)

## [0.35.0](https://github.com/udibo/oauth2/compare/0.34.0...0.35.0) (2026-10-17)

### ⚠ BREAKING CHANGES

* **server:** `runTokenServiceContractTests` now checks that
`revokeCode(code, client)` revokes nothing for a client other than the
one the code's tokens were issued to, so a custom token store that
ignores the new `client` argument fails it. Migration: honor `client` in
`revokeCode`, or pass `revokeCodeChecksClient: false` to register an
ignored case instead. A client or backend-for-frontend that exchanges
one code twice concurrently, for example two callbacks through
`EncryptedCookieAuthRequestStorage`, which has no atomic `take`, now
signs the user out: the losing exchange revokes the tokens the winner
received. Another client's replay of a spent code now fails with
`invalid code` rather than `code already used`. The new `onCodeReuse`
hook reports `codeHash`, the SHA-256 hex digest of the code, never the
code itself.

### Features

* **server:** gate code replay on the client, add atomic exchange ([#147](https://github.com/udibo/oauth2/issues/147)) ([6cda17b](https://github.com/udibo/oauth2/commit/6cda17b1fafaae30f5172b17ba6cbe0673fdfd51)), closes [udibo/oauth2#149](https://github.com/udibo/oauth2/issues/149) [#104](https://github.com/udibo/oauth2/issues/104) [#146](https://github.com/udibo/oauth2/issues/146) [#142](https://github.com/udibo/oauth2/issues/142) [#104](https://github.com/udibo/oauth2/issues/104)

## [0.34.0](https://github.com/udibo/oauth2/compare/0.33.0...0.34.0) (2026-10-17)

### ⚠ BREAKING CHANGES

* **bff:** `EncryptedCookieSessionStore` and
`EncryptedCookieAuthRequestStorage` now derive their AES-256-GCM keys
with HKDF-SHA-256, each under its own label, instead of
`SHA-256(secret)`. Cookies sealed by an earlier version no longer open.
After upgrading, each signed-in user is signed out once. A sign-in in
flight across the upgrade fails once with `unknown state parameter` and
succeeds when retried. On a rolling deploy, old and new instances can't
read each other's cookies until every instance runs this version.
`EncryptedCookieSessionStore` also refuses a cookie without its
seal-time stamp; it no longer ages one from `updatedAt`. `deriveAesKey`
is removed from `@udibo/oauth2/crypto`; use `deriveSealKey` with a
distinct `info` per purpose. No configuration change is needed. Give
each store instance and each app a secret of its own.

### Bug Fixes

* **bff:** derive each cookie store's key under its own label ([#146](https://github.com/udibo/oauth2/issues/146)) ([38cee6a](https://github.com/udibo/oauth2/commit/38cee6af8588231ed733a789835bebb706c7a7cf)), closes [#113](https://github.com/udibo/oauth2/issues/113)

## [0.33.0](https://github.com/udibo/oauth2/compare/0.32.1...0.33.0) (2026-10-17)

### ⚠ BREAKING CHANGES

* **testing:** `runSessionStoreContractTests` fails a store whose
`withRefreshLock` passes no `RefreshLease`, where it skipped the lease
checks before. Pass a lease, or set `refreshLockNeverExpires: true` when
no holder can lose the lock while its refresh runs.
`runTokenServiceContractTests` fails a token service without `rotate`
whose `save` stores a member of a revoked family as live; record revoked
families in `revokeFamily` and store any later member already revoked.
The family cases in it and in `runTokenRotationContractTests` use a
fresh `crypto.randomUUID()` per family, not `family-1` and `family-2`;
pass `makeFamilyId` if your store needs another format.

### Features

* **testing:** tighten the token and session store contracts ([#144](https://github.com/udibo/oauth2/issues/144)) ([bde0e77](https://github.com/udibo/oauth2/commit/bde0e77cf02bf8d335002b01fab56388c1c45a42)), closes [#119](https://github.com/udibo/oauth2/issues/119) [#121](https://github.com/udibo/oauth2/issues/121) [#143](https://github.com/udibo/oauth2/issues/143)

## [0.32.1](https://github.com/udibo/oauth2/compare/0.32.0...0.32.1) (2026-10-17)

### Bug Fixes

* **react:** back off renewals and let logout beat RequireAuth ([#145](https://github.com/udibo/oauth2/issues/145)) ([36f55d3](https://github.com/udibo/oauth2/commit/36f55d3c06f138f21df33d60388a23b08844aec4)), closes [#114](https://github.com/udibo/oauth2/issues/114) [#86](https://github.com/udibo/oauth2/issues/86)

## [0.32.0](https://github.com/udibo/oauth2/compare/0.31.0...0.32.0) (2026-10-16)

### Features

* **bff:** check auth_time against the recorded max_age ([#141](https://github.com/udibo/oauth2/issues/141)) ([bac1c4b](https://github.com/udibo/oauth2/commit/bac1c4bc8b9052bc148bc300e96fc3f50bf8ab6a)), closes [#140](https://github.com/udibo/oauth2/issues/140)

## [0.31.0](https://github.com/udibo/oauth2/compare/0.30.0...0.31.0) (2026-10-16)

### Features

* **server:** let the token store judge the replay grace ([#135](https://github.com/udibo/oauth2/issues/135)) ([8dd1a86](https://github.com/udibo/oauth2/commit/8dd1a867643e69157d8c24bb12a3472b3294b267)), closes [#111](https://github.com/udibo/oauth2/issues/111) [#116](https://github.com/udibo/oauth2/issues/116) [#124](https://github.com/udibo/oauth2/issues/124)

## [0.30.0](https://github.com/udibo/oauth2/compare/0.29.0...0.30.0) (2026-10-16)

### ⚠ BREAKING CHANGES

* **server:** `JwksTokenReader` refuses a JWT access token that lacks
`sub`, `iat` or `jti`, or carries one with the wrong type (`sub` and
`jti` must be non-empty strings, `iat` a number), as RFC 9068 §2.2
requires. `JwtAccessTokenClaims` now types `sub` and `iat` as required.
Migration: make sure your issuer emits these claims
(`createJwtAccessTokenGenerator` always has). For an issuer that names
its token identifier differently, set `tokenIdClaim` (for example
`tokenIdClaim: "uti"` for Microsoft Entra ID).

## Closes

Nothing. No issue in this repository tracks it.

🤖 Generated with [Claude Code](https://claude.com/claude-code)

### Bug Fixes

* **server:** require RFC 9068 claims in JwksTokenReader ([#139](https://github.com/udibo/oauth2/issues/139)) ([53add29](https://github.com/udibo/oauth2/commit/53add29e39ec774d70af6b39351cd0eceb57dd4f))

## [0.29.0](https://github.com/udibo/oauth2/compare/0.28.0...0.29.0) (2026-10-16)

### ⚠ BREAKING CHANGES

* **server:** a request that combines HTTP Basic with a body
`client_secret` or `client_assertion`, or a body `client_secret` with a
`client_assertion`, is refused with `400 invalid_request` instead of
authenticating by the Basic header. A body `client_id` sent with Basic
credentials must name the same client, and a malformed Basic header is
answered with `401 invalid_client` even when the body names a client.
Migration: configure each client to send its credentials by one method
only, either HTTP Basic (`client_secret_basic`) or `client_id` and
`client_secret` in the body (`client_secret_post`).

## Closes

Nothing. No issue in this repository tracks it.

🤖 Generated with [Claude Code](https://claude.com/claude-code)

### Bug Fixes

* **server:** refuse more than one client auth method ([#137](https://github.com/udibo/oauth2/issues/137)) ([267d9e3](https://github.com/udibo/oauth2/commit/267d9e31c9a377de7c9e4da1bae05e1cc152c49f))

## [0.28.0](https://github.com/udibo/oauth2/compare/0.27.0...0.28.0) (2026-10-16)

### ⚠ BREAKING CHANGES

* `DirectClient.handleAuthorizationCallback` throws the
typed error class for an authorization-response error code that has one
(`AccessDeniedError`, `LoginRequiredError`, `ConsentRequiredError`,
`InteractionRequiredError`, `AccountSelectionRequiredError`, …) instead
of a generic `OAuth2Error`; such an error is no longer `instanceof
OAuth2Error`, and its `status` and `name` are the class's
(`access_denied` is 401, the OIDC codes 400, `temporarily_unavailable`
503). Check `isOAuth2Error(error)` and `error.extensions.error` instead
of `instanceof OAuth2Error`. `HonoBff` throws at construction for a
pinned `max_age` that is not a non-negative integer, and with `max_age`
pinned, `/auth/callback` fails with `login_required` when the ID token's
`auth_time` is missing, more than 60 seconds in the future, or older
than `max_age` plus 60 seconds, or when `scope` is in `forwardedParams`
and the token response has no ID token.

## Testing

- `pnpm check` passes. `pnpm test --maxWorkers=6`: 139 files, 3701
passed, 14 skipped.
- Every new test was run against the unfixed code first:
- `direct-client.test.ts`: four callback cases and four token-endpoint
cases. All 8 failed at `instanceof`.
- `bff.test.ts`, "ID token auth_time against a pinned max_age": 8 of the
refusal tests failed with `302` where they expect `400`, and the
construction test failed with "not to be reached". The guards passed
before and after: within `max_age`, no pinned `max_age`, no ID token.
- Example `main.test.ts` and template `auth.test.ts`, "prompt and
max_age on the embedded authorization server": all 4 failed in each. The
`prompt=login` tests landed on `/auth/callback` (`login_required`)
instead of `/login`, and the `max_age` test got no code.
- Security-review follow-ups, each checked against a mutation:
- The missing ID token with a forwarded `scope` is refused. Reverting
the condition to `idToken` alone fails `refuses a missing ID token when
the browser chooses the scope`.
- With two spellings pinned, the stricter value wins. Swapping
`Math.min` for `Math.max` fails `checks the strictest max_age when two
spellings are pinned`.
- Prototype codes stay generic: `?error=constructor`, `__proto__`,
`toString` and `hasOwnProperty` give a generic `OAuth2Error` with status
500. Dropping the `Object.hasOwn` guard fails all 4.
- The future clock-skew allowance is pinned. An `auth_time` 50 seconds
ahead of the BFF is accepted, and dropping the allowance (`age < 0`)
fails `allows an auth_time up to a minute ahead of the BFF's clock`.
- Seeded mutations, each killed by the named test:
  - Skew allowance removed or doubled.
  - Future check removed.
  - `max_age=0` given an age limit.
  - Exact-case name match.
  - Check removed (8 failures).
  - Construction validation removed.
  - Callback errors left untyped (4 failures).
  - `login_required` map entry removed (2 failures).
- In the example and in the template: any-request match (2 failures),
unbounded window, `auth_time` dropped.

## Not in this PR

- The `claims` request parameter. It needs request parsing and
validation, persistence on the authorization code and token records, a
`userClaims` signature that receives the requested claims, the UserInfo
and ID-token paths, and the discovery flag. That's too large for this

### Features

* check auth_time for a pinned max_age and type OIDC errors ([#138](https://github.com/udibo/oauth2/issues/138)) ([eb5850a](https://github.com/udibo/oauth2/commit/eb5850aa6f5fb2bc4de093554d61a219b3be6a95)), closes [#132](https://github.com/udibo/oauth2/issues/132) [#130](https://github.com/udibo/oauth2/issues/130) [#132](https://github.com/udibo/oauth2/issues/132) [#134](https://github.com/udibo/oauth2/issues/134) [#140](https://github.com/udibo/oauth2/issues/140) [#134](https://github.com/udibo/oauth2/issues/134)
* **identity:** check iss in external sign-in callbacks ([#136](https://github.com/udibo/oauth2/issues/136)) ([b1a910e](https://github.com/udibo/oauth2/commit/b1a910ea2500467cc6dbcbcd4e1231405f9b5908)), closes [#130](https://github.com/udibo/oauth2/issues/130) [#130](https://github.com/udibo/oauth2/issues/130) [#133](https://github.com/udibo/oauth2/issues/133)

## [0.27.0](https://github.com/udibo/oauth2/compare/0.26.0...0.27.0) (2026-10-16)

### ⚠ BREAKING CHANGES

* **server:** the authorize endpoint now enforces OpenID Connect
authentication controls it used to ignore. prompt=login and max_age=0
answer login_required unless authenticateUser returns reauthenticated:
true (true only when the user signed in again for this request). Any
max_age answers login_required when the returned authenticationContext
has no auth_time (even after a re-authentication), when auth_time is
more than 60 seconds ahead of the server clock, or, for max_age above
zero, when auth_time is older than max_age (also after a
re-authentication). Use satisfiesAuthenticationRequest(authentication,
result) in authenticateUser to redirect to login instead. prompt=none
turns a login or consent Response into login_required or
consent_required. prompt=consent with no handleConsent answers
consent_required. prompt values other than none, login and consent are
refused with invalid_request unless listed in the new
promptValuesSupported option. A repeated or malformed prompt, max_age or
acr_values is invalid_request. The ID token's auth_time and acr now come
from the recorded authenticationContext, present exactly when it has
them, whatever userClaims returns.
createMemoryAuthorizationServer().authorize() with its default user now
gives login_required for prompt=login and for any max_age, and
consent_required for prompt=consent without handleConsent; pass an
authenticateUser that reports auth_time and reauthenticated, and a
handleConsent, to drive those flows.
🤖 Generated with [Claude Code](https://claude.com/claude-code)

### Features

* **server:** enforce prompt, max_age and acr_values ([#132](https://github.com/udibo/oauth2/issues/132)) ([085d6b3](https://github.com/udibo/oauth2/commit/085d6b39aefd9268b90fe6c92779ac81f360f4c6)), closes [#130](https://github.com/udibo/oauth2/issues/130) [#129](https://github.com/udibo/oauth2/issues/129)

## [0.26.0](https://github.com/udibo/oauth2/compare/0.25.0...0.26.0) (2026-10-16)

### ⚠ BREAKING CHANGES

* DirectClient (with `issuer`) and HonoBff refuse an
authorization response whose `iss` is not the discovered issuer, or that
omits `iss` when the server advertises
`authorization_response_iss_parameter_supported`. If your authorization
endpoint is served from a host whose issuer differs from the one clients
discover, pass that origin through `login({ origin })` /
`resolveOrigin`, or give the server one issuer for every host.

## Testing

- Rebased on main with #131. `pnpm check` passes, and `pnpm test
--maxWorkers=6` passes: 138 files, 3592 tests.
- Security-review follow-up (L1): `keeps the discovery endpoint's own
error out of the callback response` points discovery at a 404 OAuth JSON
body containing a sentinel. It failed against the previous head
(`not_found` plus the sentinel came back), including under an
`exposedMessage` → `message` mutation. It now gets `server_error` and
the exact fixed description. Two seeded mutations were also killed:
treating every error as a refusal, and dropping the
`temporarily_unavailable` mapping. The new
`handleAuthorizationCallback(…, { origin })` tests failed before the
origin was threaded through.
- New tests in `authorization-server.test.ts`, `direct-client.test.ts`
and `bff.test.ts` (each in an "RFC 9207" block). Before the change,
every server, client and BFF test that asserts the new behavior failed
at its assertion. The guard tests passed throughout: missing `iss`
accepted when not advertised, endpoints-mode clients, and no issuer
resolved.
- Seeded mutations, each killed by named tests: error redirect without
`iss`, metadata flag dropped, any `iss` accepted, missing `iss`
accepted, duplicates accepted, origin retargeting dropped (client and
BFF), error path unchecked, trailing-slash-tolerant compare, BFF check
removed, BFF origin not passed, no `error` event on refusal.

## Not in this PR

The external sign-in connectors (`oidcProvider`, `oauth2Provider`,
Google, Apple) still don't check the upstream provider's `iss`.
`ExternalProfileInput` carries only the code, so checking it means
widening that seam. This is listed in known limitations as a follow-up.

## Closes

### Features

* send and check iss in authorization responses ([#130](https://github.com/udibo/oauth2/issues/130)) ([b3119e7](https://github.com/udibo/oauth2/commit/b3119e720b65eab6f181c0ba679ba0204fac6ad4)), closes [#128](https://github.com/udibo/oauth2/issues/128)

## [0.25.0](https://github.com/udibo/oauth2/compare/0.24.0...0.25.0) (2026-10-15)

### Features

* **server:** add an atomic rotate capability to the token store ([#123](https://github.com/udibo/oauth2/issues/123)) ([34224ef](https://github.com/udibo/oauth2/commit/34224efe9e0fb79eb359998b857d3dc51f38a5aa)), closes [#119](https://github.com/udibo/oauth2/issues/119) [#119](https://github.com/udibo/oauth2/issues/119) [#104](https://github.com/udibo/oauth2/issues/104) [#122](https://github.com/udibo/oauth2/issues/122)

## [0.24.0](https://github.com/udibo/oauth2/compare/0.23.0...0.24.0) (2026-10-14)

### Features

* **bff:** fence refresh writes on the refresh lock's lease ([#120](https://github.com/udibo/oauth2/issues/120)) ([033cdfe](https://github.com/udibo/oauth2/commit/033cdfea0021f420dac3f077c5ee5eda9acb0bb4)), closes [#105](https://github.com/udibo/oauth2/issues/105) [#105](https://github.com/udibo/oauth2/issues/105) [#109](https://github.com/udibo/oauth2/issues/109) [#110](https://github.com/udibo/oauth2/issues/110) [#111](https://github.com/udibo/oauth2/issues/111) [#116](https://github.com/udibo/oauth2/issues/116) [#118](https://github.com/udibo/oauth2/issues/118) [#117](https://github.com/udibo/oauth2/issues/117)

## [0.23.0](https://github.com/udibo/oauth2/compare/0.22.0...0.23.0) (2026-10-14)

### ⚠ BREAKING CHANGES

* **server:** /revoke given a refresh token that rotation already
replaced now revokes its whole rotation family, including the live
successor and its access tokens, when the token service stamps rotatedAt
in revokeRotated and implements getRevokedRefreshToken and revokeFamily
(as MemoryTokenService does). A client that revokes its previous refresh
token after a successful refresh now ends the session it just renewed:
revoke only the current token, at sign-out. A token service that does
not stamp rotatedAt keeps the earlier behavior, and also loses
replayGraceSeconds.
🤖 Generated with [Claude Code](https://claude.com/claude-code)

### Features

* **server:** revoke the family of a rotated-out refresh token ([#116](https://github.com/udibo/oauth2/issues/116)) ([a49582d](https://github.com/udibo/oauth2/commit/a49582df6aef2146a85812032805b05d899030b5)), closes [#115](https://github.com/udibo/oauth2/issues/115)

## [0.22.0](https://github.com/udibo/oauth2/compare/0.21.3...0.22.0) (2026-10-14)

### Features

* **server:** add an opt-in replay grace to the refresh token grant ([#111](https://github.com/udibo/oauth2/issues/111)) ([e474207](https://github.com/udibo/oauth2/commit/e474207e3e7f90c1593996b6102c0c270c5617d7)), closes [#97](https://github.com/udibo/oauth2/issues/97) [#105](https://github.com/udibo/oauth2/issues/105)
* **bff:** answer a pre-refresh cookie with the session that replaced it ([#110](https://github.com/udibo/oauth2/issues/110)) ([6f6e730](https://github.com/udibo/oauth2/commit/6f6e7301936d0ccb478996a5c84e82dd37e1c414)), closes [#105](https://github.com/udibo/oauth2/issues/105) [#109](https://github.com/udibo/oauth2/issues/109) [#97](https://github.com/udibo/oauth2/issues/97) [#105](https://github.com/udibo/oauth2/issues/105)

## [0.21.3](https://github.com/udibo/oauth2/compare/0.21.2...0.21.3) (2026-10-14)

### Bug Fixes

* **bff:** keep the session Set-Cookie on auth error responses ([#109](https://github.com/udibo/oauth2/issues/109)) ([5ea3693](https://github.com/udibo/oauth2/commit/5ea36934cafddcf38d47c5ce96487bb0d4621ff9)), closes [#108](https://github.com/udibo/oauth2/issues/108)

## [0.21.2](https://github.com/udibo/oauth2/compare/0.21.1...0.21.2) (2026-10-14)

### Bug Fixes

* put a deadline on the connectors' provider reads ([#112](https://github.com/udibo/oauth2/issues/112)) ([ccd445e](https://github.com/udibo/oauth2/commit/ccd445e41f2d7a11be8fde2348babafddc96f9d7)), closes [#106](https://github.com/udibo/oauth2/issues/106) [#107](https://github.com/udibo/oauth2/issues/107)

## [0.21.1](https://github.com/udibo/oauth2/compare/0.21.0...0.21.1) (2026-10-14)

### Bug Fixes

* **bff:** refresh a session once across instances sharing a store ([#105](https://github.com/udibo/oauth2/issues/105)) ([33e90de](https://github.com/udibo/oauth2/commit/33e90de9265c7bdb9b9ae315078dfeb81cb38b8b)), closes [#97](https://github.com/udibo/oauth2/issues/97)

## [0.21.0](https://github.com/udibo/oauth2/compare/0.20.0...0.21.0) (2026-10-14)

### ⚠ BREAKING CHANGES

* `JwksTokenReader` refuses a discovery document or JWKS
over 256 KiB, `IntrospectionTokenReader` refuses an introspection
response over 64 KiB, and `breachedPasswordValidator` treats a range
response over 1 MiB as unavailable. Set `maxResponseBytes` to raise any
of these caps. The external connectors refuse profile, UserInfo and
Apple JWKS responses over 64 KiB, and `udibo-oauth2 idp dev` answers 413
to a body over 64 KiB.

## Tradeoffs

- The connectors get no option. Their token exchange already uses a
fixed 64 KiB cap, and an option for profile reads alone would be
inconsistent with it.
- No separate key-count limit on the JWKS. The byte cap bounds the
count, and keys are imported lazily.

## Closes

### Bug Fixes

* cap the responses the package reads from servers it calls ([#106](https://github.com/udibo/oauth2/issues/106)) ([7892c47](https://github.com/udibo/oauth2/commit/7892c47d91a420aceb356b433946039ef1af480c)), closes [#90](https://github.com/udibo/oauth2/issues/90) [#52](https://github.com/udibo/oauth2/issues/52)

## [0.20.0](https://github.com/udibo/oauth2/compare/0.19.0...0.20.0) (2026-10-14)

### ⚠ BREAKING CHANGES

* **server:** `realm` must be printable ASCII. A realm with any other
character, including Latin-1 letters such as `"Café"` that the header
used to carry, now makes the `ResourceServer` / `AuthorizationServer`
constructor (and the `realm` setter) throw a `TypeError`. Pass an ASCII
form of the name instead. `realm` is now an accessor, so a subclass that
redeclares it as a field must use an accessor too.

## Verification

- New tests in `src/server/resource-server.test.ts`,
`src/adapters/hono/resource-server.test.ts` and
`src/server/endpoint-error-format.test.ts`, run against `main` first: 26
failed. Hono `protect()` with a reader message outside Latin-1 answered
`500` (expected `401`); core `handleAuthError` threw `TypeError: Cannot
convert argument to a ByteString … value of 321`; non-ASCII realms
constructed without error; the `Basic` challenge came out as `Basic
realm="Acme "Prod" \ API"`.
- With the fix those pass; each asserts `401`, the exact challenge, and
the full message in the oauth2 and problem-details bodies.
- Review follow-up tests, red at the previous head (6 failed):
`handleAuthError(new InvalidTokenError("db row 42 for tenant acme-secret
missing", { expose: false }))` put that text in the header while the
body was generic; `{ exposedMessage: "token rejected" }` and an
`error_description` extension were ignored by the header; `files:wrïte
files:read` advertised `scope="files:read"`. All pass now.
- Seeded mutation: dropping the `u` flag from the description pattern
(an emoji becomes `??`) fails 3 tests.
- `pnpm check` and `pnpm test` (132 files, 3375 tests) pass on Node 26.

## Risk

**Door:** one-way once released (published package, breaking for
non-ASCII realms). The change touches only how the challenge header is
built and what `realm` accepts; bodies, status codes and error codes are
unchanged. The header now discloses no more than the body does.

## Tradeoffs

- Sanitizing the realm too, instead of rejecting it, was rejected: a
silently rewritten realm is a configuration surprise, and a startup
error points at the line to fix.
- Latin-1 (obs-text) realms were not kept: RFC 9110 treats obs-text as
opaque and clients decode it inconsistently.

## Closes

### Bug Fixes

* **server:** keep WWW-Authenticate challenges in the header charset ([#103](https://github.com/udibo/oauth2/issues/103)) ([b2de5cf](https://github.com/udibo/oauth2/commit/b2de5cfa06fb38208391cf60b138f743b3fda045)), closes [#54](https://github.com/udibo/oauth2/issues/54)

## [0.19.0](https://github.com/udibo/oauth2/compare/0.18.0...0.19.0) (2026-10-13)

### ⚠ BREAKING CHANGES

* **server:** `errorFormat` now governs only protected-resource
refusals (`protect()`, `handleAuthError`, `createErrorResponse` and
UserInfo). An authorization server's OAuth endpoints always answer
errors as RFC 6749 §5.2 JSON (`{ error, error_description, error_uri }`
as `application/json`), even with `errorFormat: "problem-details"`. A
client that parsed problem details (`status`, `title`, `detail`) from
those endpoints reads `error` and `error_description` instead.
`toOAuth2Error` no longer copies an error's `type` into
`extensions.error_uri`, so a problem-details body carries the URI in
`type` alone; read `type` there. The RFC 6749 format still emits
`error_uri` from `type`. Servers that used the default `"oauth2"` format
see no change.

## Changes

- `src/server/_error-response.ts` (internal): the RFC 6749 serializer
that was `ResourceServer`'s private `#createOAuth2ErrorResponse`, plus
the header copy. Both servers now share it.
- `ResourceServer.createErrorResponse` produces the same output as
before.
- `AuthorizationServer`: the ten endpoint error sites go through a
private `#handleEndpointError`. It normalizes the error, runs the
endpoint's prepare callback (`Cache-Control: no-store`, `Pragma:
no-cache`, and `WWW-Authenticate: Basic realm=…` on a client-auth 401),
honours `throwOnError`, and serializes in the RFC format. UserInfo still
uses `handleAuthError`.
- `errorFormat` JSDoc, the provider guide (new _Error responses_
section), protect-an-api and known limitations now describe the narrower
scope. `llms-full.txt` is regenerated.
- They also correct the description of the problem-details body for
protected-resource refusals. The old JSDoc said
`detail`/`error_description` and `type`/`error_uri` carry the same
values. The body holds `status`, `title`, `detail`, `type` when set,
`error` and extensions such as `requiredScope`. The `WWW-Authenticate`
challenge carries `error` and `error_description`.
- `toOAuth2Error` keeps mirroring `extensions.error_uri` into `type`,
but no longer mirrors `type` into `extensions.error_uri`. Its JSDoc is
updated. Two existing `resource-server.test.ts` cases pinned that
mirror: one asserted the error was mutated, one asserted `error_uri` in
a problem body. I changed both deliberately to the new contract and
renamed them for the rule they now pin.
- `protocol-parameters.test.ts`: the "keeps problem details … on
malformed forms" cases asserted the old contract. They now assert the
RFC format with the no-store headers under `errorFormat:
"problem-details"`.

## Testing

- `src/server/endpoint-error-format.test.ts` runs on the core and Hono
transports. Every endpoint error is tested under both `errorFormat`
values, for `application/json;charset=UTF-8`, status, `error`,
`error_description`, no problem members, and the expected headers. The
response is also asserted identical across the two values.
- It includes a metadata error (resolve throws), a JWKS key-provider
failure, and wrong-`Basic` cases on token and revocation that assert
`WWW-Authenticate: Basic realm="Service"`.
  - Neither 500 leaks its internal message.
- The UserInfo and `handleAuthError` cases assert
`application/problem+json` under `problem-details` and RFC JSON under
`oauth2`.
- Red on `main`: all 24 problem-details endpoint cases failed with
`expected 'application/problem+json' to be
'application/json;charset=UTF-8'`. All 24 "identical under either
errorFormat" cases failed too. The 32 oauth2-format and bearer cases
passed.
- Seeded mutations, each restored afterwards:
- Metadata site back to `handleError`: only the 4 metadata cases failed.
- JWKS provider-failure site back to `handleError`: only the 4
JWKS-failure cases failed.
- Token or revocation prepare removed: that endpoint's 8 cases failed on
`no-store`.
- Basic challenge header renamed: the 8 wrong-`Basic` cases failed on
`WWW-Authenticate`.
- Protected-resource refusal bodies are pinned per format. Under
problem-details, `invalid_token`, `insufficient_scope` (plus
`requiredScope`) and missing-credentials refusals carry exactly
`status`, `title`, `detail` and `error`. Under oauth2 they carry exactly
`error` and `error_description`. `error_description` and `error_uri`
appear only when set as extensions. The challenge carries
`error_description` under both formats. A refusal with `type` set keeps
the URI in `type` alone, with no `error_uri` and no mutation. That case
was red before the `toOAuth2Error` change, with `"error_uri" in body`
true. A typed endpoint error still answers `{ error, error_description,
error_uri }`, with `error_uri` taken from `type`. Making the
problem-details path copy the message into `error_description` turned
the three member-set cases red.
- `pnpm check` passed. `pnpm test` passed: 132 files, 3338 tests.

## Related Issues

None.

🤖 Generated with [Claude Code](https://claude.com/claude-code)

Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>

### Features

* **server:** answer OAuth endpoint errors in the RFC 6749 format ([#102](https://github.com/udibo/oauth2/issues/102)) ([c1e8bd5](https://github.com/udibo/oauth2/commit/c1e8bd5240a9e513c22fc453c867274271b61465))

## [0.18.0](https://github.com/udibo/oauth2/compare/0.17.1...0.18.0) (2026-10-13)

### ⚠ BREAKING CHANGES

* `AccountLockout` and `RateLimiter` require `store`.
Pass a `LockoutStore` and a `RateLimitStore` every instance shares, or
`new MemoryLockoutStore()` and `new MemoryRateLimitStore()` for the old
single-process behavior. `MemoryLockoutStore` now forgets an account's
failures 24 hours after the last one (`ttlMs`) and holds at most 10,000
records (`maxEntries`). Outside a browser, a `DirectClient` that signs
users in or runs the device flow requires `authRequestStorage` (on the
client or per call) and `refreshTokenStorage`; pass `new
MemoryAuthRequestStorage()` and `new MemoryRefreshTokenStorage()` for
the old single-process behavior. Client-credentials use needs neither.
Web and service workers have no `document`, so they count as outside a
browser and must pass these stores too.

### Features

* require the lockout, rate-limit and server-side client stores ([#101](https://github.com/udibo/oauth2/issues/101)) ([6494148](https://github.com/udibo/oauth2/commit/6494148a1e8960fa020ffe2e360def15ad868072)), closes [#94](https://github.com/udibo/oauth2/issues/94) [#94](https://github.com/udibo/oauth2/issues/94) [#95](https://github.com/udibo/oauth2/issues/95) [#96](https://github.com/udibo/oauth2/issues/96) [#96](https://github.com/udibo/oauth2/issues/96) [#99](https://github.com/udibo/oauth2/issues/99) [#97](https://github.com/udibo/oauth2/issues/97) [#94](https://github.com/udibo/oauth2/issues/94) [#95](https://github.com/udibo/oauth2/issues/95) [#96](https://github.com/udibo/oauth2/issues/96)

## [0.17.1](https://github.com/udibo/oauth2/compare/0.17.0...0.17.1) (2026-10-13)

### Bug Fixes

* use the RFC 7638 thumbprint as the kid of a kid-less signing key ([#100](https://github.com/udibo/oauth2/issues/100)) ([f5b5f88](https://github.com/udibo/oauth2/commit/f5b5f88c7a27a3404879900b04988f63d98e9668)), closes [#99](https://github.com/udibo/oauth2/issues/99) [#98](https://github.com/udibo/oauth2/issues/98)

## [0.17.0](https://github.com/udibo/oauth2/compare/0.16.0...0.17.0) (2026-10-12)

### ⚠ BREAKING CHANGES

* `HonoBffOptions.sessionStore` and
`HonoBffOptions.authRequestStorage` are required, and `HonoBff` no
longer falls back to the client's `authRequestStorage`. For the old
single-process behavior pass `sessionStore: new MemorySessionStore()`
and `authRequestStorage: new MemoryAuthRequestStorageFactory()`. With
more than one instance pass `EncryptedCookieSessionStore` and
`EncryptedCookieAuthRequestStorage` with a secret every instance shares
(sign-out cannot invalidate a copied session cookie before its
`maxAgeMs`), or stores over shared storage when you need revocation. A
`forRequest` that returns no storage now fails the sign-in instead of
falling back. If the `DirectClient` was given its own
`authRequestStorage`, pass it to the BFF as `authRequestStorage: {
forRequest: () => storage }`.

### Features

* require HonoBff's session and auth-request stores ([#99](https://github.com/udibo/oauth2/issues/99)) ([6bcb570](https://github.com/udibo/oauth2/commit/6bcb5709ee6252458c6facb7729fc2f21f22c403)), closes [#94](https://github.com/udibo/oauth2/issues/94) [#95](https://github.com/udibo/oauth2/issues/95) [#96](https://github.com/udibo/oauth2/issues/96) [#97](https://github.com/udibo/oauth2/issues/97) [#98](https://github.com/udibo/oauth2/issues/98) [#93](https://github.com/udibo/oauth2/issues/93)

## [0.16.0](https://github.com/udibo/oauth2/compare/0.15.2...0.16.0) (2026-10-12)

### ⚠ BREAKING CHANGES

* `safeReturnTo`, `HonoBff` and `loginContinuation` cap
`return_to` at 2048 UTF-16 code units by default (`maxReturnToLength` /
`maxLength` to change it); `MemoryAuthRequestStorage` holds at most 1000
records (`maxEntries`); `EncryptedCookieAuthRequestStorage` rejects a
`maxPending` that is not a positive integer; with `rpInitiatedLogout`, a
configured `redirectUri` and no `resolveOrigin`,
`post_logout_redirect_uri` uses the `redirectUri`'s origin instead of
the request's, so a BFF serving several hosts needs `resolveOrigin` or
`deriveRedirectUri`.

🤖 Generated with [Claude Code](https://claude.com/claude-code)

### Bug Fixes

* bound pending sign-ins and use the app origin behind TLS proxies ([#92](https://github.com/udibo/oauth2/issues/92)) ([5ec0376](https://github.com/udibo/oauth2/commit/5ec0376e385e3400a4e302d0304704b79a4293d6)), closes [#91](https://github.com/udibo/oauth2/issues/91)

## [0.15.2](https://github.com/udibo/oauth2/compare/0.15.1...0.15.2) (2026-10-12)

### Bug Fixes

* cap the body reads the resource server and identity routes make before authenticating ([#90](https://github.com/udibo/oauth2/issues/90)) ([050c345](https://github.com/udibo/oauth2/commit/050c34585ff468c8254c70c3f915753c6cc5fb5d))

## [0.15.1](https://github.com/udibo/oauth2/compare/0.15.0...0.15.1) (2026-10-12)

### Bug Fixes

* rebuild the request attachToken hands on from its parts ([#89](https://github.com/udibo/oauth2/issues/89)) ([f44d48c](https://github.com/udibo/oauth2/commit/f44d48c10f0ee1a3d71a8077a26f9676b285405c))

## [0.15.0](https://github.com/udibo/oauth2/compare/0.14.1...0.15.0) (2026-10-10)

### Features

* run on Node and publish to npm and JSR from one TypeScript source ([ec64cc5](https://github.com/udibo/oauth2/commit/ec64cc546f3e093c1fe1b5d87fd24c0e8614144f))

### Bug Fixes

* **release:** push the release commit over the deploy key's SSH remote ([#88](https://github.com/udibo/oauth2/issues/88)) ([1744d2f](https://github.com/udibo/oauth2/commit/1744d2fce3a007a0502edc20c653fbebc57b3b4f))

## [0.14.1](https://github.com/udibo/oauth2/compare/0.14.0...0.14.1) (2026-10-09)

### Bug Fixes

- **bff:** destroy the session a new sign-in replaces
  ([#85](https://github.com/udibo/oauth2/issues/85))
  ([224995c](https://github.com/udibo/oauth2/commit/224995cd0b324c6601a0f8b025018747e4ae0a01))

## [0.14.0](https://github.com/udibo/oauth2/compare/0.13.0...0.14.0) (2026-10-07)

### ⚠ BREAKING CHANGES

- Login sessions follow the browser, not `signInAs`. Repeated authorization
  requests after one `signInAs` no longer share a session; each starts its own
  unless it sends back the session cookie the tenant set, so a test that relied
  on a second sign-in revoking the first credential must carry that cookie.
  Conversely, calling `signInAs` again no longer starts a new browser: a browser
  that carries the cookie continues its session for the same person, so a test
  modelling two devices needs two cookie jars (browser contexts). Revoking
  someone's last accepted role in an organization through
  `DELETE
…/members/:userId/:role` now also withdraws their pending memberships
  and unaccepted invitations there and drops the permissions `addMember` seeded,
  so a later accept of such an offer answers `invalid` and rejoining restores
  nothing. `TenantContractFixture` requires a new `addRole(permissions)` hook
  that defines a tenant-wide role and returns its id.

🤖 Generated with [Claude Code](https://claude.com/claude-code)

### Features

- mirror member roles and per-sign-in sessions in the fake tenant
  ([#84](https://github.com/udibo/oauth2/issues/84))
  ([e94a8d7](https://github.com/udibo/oauth2/commit/e94a8d7e1cc602e0c0b85edee3cc6eae9c27f472))

## [0.13.0](https://github.com/udibo/oauth2/compare/0.12.2...0.13.0) (2026-10-07)

### ⚠ BREAKING CHANGES

- **server:** `ClientCredentialsGrant` refuses a token request that presents no
  client secret with 401 `invalid_client`. Register machine clients as
  confidential and authenticate them with their client secret, by HTTP Basic or
  `client_secret` in the body. A client service written before 0.9.2 must pass
  `runClientServiceContractTests`, or `client_credentials` is not limited to
  confidential clients.

### Bug Fixes

- **server:** admit only confidential clients to client_credentials
  ([#83](https://github.com/udibo/oauth2/issues/83))
  ([638123e](https://github.com/udibo/oauth2/commit/638123eb53de8e3024428a777489a283996b66c1))

## [0.12.2](https://github.com/udibo/oauth2/compare/0.12.1...0.12.2) (2026-10-03)

### Bug Fixes

- use placeholders in example commands
  ([#80](https://github.com/udibo/oauth2/issues/80))
  ([d359857](https://github.com/udibo/oauth2/commit/d3598576b54121428f8763f584895b98334d8576)),
  closes [#79](https://github.com/udibo/oauth2/issues/79)

## [0.12.1](https://github.com/udibo/oauth2/compare/0.12.0...0.12.1) (2026-10-03)

### Bug Fixes

- reject duplicate singleton form parameters
  ([#70](https://github.com/udibo/oauth2/issues/70))
  ([5b0a05f](https://github.com/udibo/oauth2/commit/5b0a05f72c904909cf3c6e42246bbe484e5c453b)),
  closes [#69](https://github.com/udibo/oauth2/issues/69)

# [0.12.0](https://github.com/udibo/oauth2/compare/0.11.1...0.12.0) (2026-10-03)

- fix!: validate finite clock skew
  ([#68](https://github.com/udibo/oauth2/issues/68))
  ([a817697](https://github.com/udibo/oauth2/commit/a817697306f5a0d686334c86ec92dbfa1796d2b0)),
  closes [#66](https://github.com/udibo/oauth2/issues/66)

### BREAKING CHANGES

- `ResourceServer.clockSkewSeconds` is now an accessor. Subclasses must
  configure it through constructor options or assignment rather than redeclaring
  a class field; reflection that expects an own property must read it directly.
  Non-finite, negative, or millisecond-overflowing skew is rejected at
  construction and on reassignment.

## Closes

## [0.11.1](https://github.com/udibo/oauth2/compare/0.11.0...0.11.1) (2026-10-03)

### Bug Fixes

- **ci:** reject private release references
  ([#67](https://github.com/udibo/oauth2/issues/67))
  ([b0cbbb9](https://github.com/udibo/oauth2/commit/b0cbbb9ec050e335b8a049bd779a8f68e2fa63ae)),
  closes [#24](https://github.com/udibo/oauth2/issues/24)

# [0.11.0](https://github.com/udibo/oauth2/compare/0.10.0...0.11.0) (2026-10-02)

### Features

- **testing:** add identity store contracts
  ([#65](https://github.com/udibo/oauth2/issues/65))
  ([4d9d7ad](https://github.com/udibo/oauth2/commit/4d9d7ade9a5ec28989e6708b42ac0805a0632e15))

# [0.10.0](https://github.com/udibo/oauth2/compare/0.9.2...0.10.0) (2026-10-02)

- feat!: add machine clients to the fake tenant
  ([#60](https://github.com/udibo/oauth2/issues/60))
  ([5c01bfe](https://github.com/udibo/oauth2/commit/5c01bfe86a9ad7795575f594d874f15edc383c5b))

### BREAKING CHANGES

- the fake tenant's introspection endpoint answers `{
active: false }` to a
  public client, and to a confidential client asking about a token issued to
  another client. A `client_credentials` request from a client registered
  without a secret answers 401 `invalid_client`. Fixtures passed to
  `runTenantContractTests` must implement
  `TenantContractFixture.addMachineClient`, which registers a
  `client_credentials` application with a scopes allowlist,
  administrator-assigned permissions and an optional `confidential` flag. It
  returns the application's id and, when confidential, its secret;
  `TenantContractClient.secret` is optional.

## [0.9.2](https://github.com/udibo/oauth2/compare/0.9.1...0.9.2) (2026-10-02)

### Bug Fixes

- **server:** resolve discovery scopes per request
  ([#63](https://github.com/udibo/oauth2/issues/63))
  ([3dde4b8](https://github.com/udibo/oauth2/commit/3dde4b8066bafd9bb64b846a5ea3368eb9758531))

## [0.9.1](https://github.com/udibo/oauth2/compare/0.9.0...0.9.1) (2026-10-01)

### Bug Fixes

- stop reusing a stalled HTTP/2 connection
  ([#61](https://github.com/udibo/oauth2/issues/61))
  ([3c80f93](https://github.com/udibo/oauth2/commit/3c80f9300aeb76d4d6d1ecbee8dd8c5d56502684))

# [0.9.0](https://github.com/udibo/oauth2/compare/0.8.0...0.9.0) (2026-09-27)

### Features

- **server:** let apps refuse logout redirects
  ([#57](https://github.com/udibo/oauth2/issues/57))
  ([5e1a1df](https://github.com/udibo/oauth2/commit/5e1a1dfc741b530f6f396be964e769e09e0870b0))

# [0.8.0](https://github.com/udibo/oauth2/compare/0.7.0...0.8.0) (2026-09-26)

- feat!: add readSession and fake tenant org/account APIs
  ([#46](https://github.com/udibo/oauth2/issues/46))
  ([17e28ab](https://github.com/udibo/oauth2/commit/17e28ab5750b807ba0d3d85cd931071a9491b01c))

### BREAKING CHANGES

- TenantContractFixture asks more of a fixture. linkAccount is now required and
  links an external account to a person. addUser must honor its optional
  profile: give the person profile.email, verify it unless emailVerified is
  false, and with password false leave them no password while signIn can still
  sign them in. signIn takes a third argument, and with { sameBrowser: true } it
  must sign the person in from the browser their previous sign-in used. The
  fixture's client must be first-party. createFakeTenant also changed: a second
  authorization under one signInAs revokes a first-party application's earlier
  credentials, so call signInAs before each sign-in that should stay
  independent, or register the client with type "third-party". A membership
  seeded without roles, or with [], now holds ["member"] instead of none.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>

- fix(testing): isolate concurrent session issuance

# [0.7.0](https://github.com/udibo/oauth2/compare/0.6.0...0.7.0) (2026-09-25)

- feat(client)!: report pre-header timeouts as unavailable
  ([#49](https://github.com/udibo/oauth2/issues/49))
  ([f56a5f4](https://github.com/udibo/oauth2/commit/f56a5f48596e3b18cb635e041c1799aabf0e9001)),
  closes [#43](https://github.com/udibo/oauth2/issues/43)

### Features

- **server:** cap unauthenticated request bodies
  ([#53](https://github.com/udibo/oauth2/issues/53))
  ([2d1a556](https://github.com/udibo/oauth2/commit/2d1a5560d0464c54da307ab2fc5ac3416ffa6086)),
  closes [#44](https://github.com/udibo/oauth2/issues/44)
  [#44](https://github.com/udibo/oauth2/issues/44)
- **testing:** let a shared auth-request store scope clear
  ([#51](https://github.com/udibo/oauth2/issues/51))
  ([eeb833d](https://github.com/udibo/oauth2/commit/eeb833d341603aa813c80f14a4502733fa127191))

### BREAKING CHANGES

- an unreachable endpoint or a deadline before response headers now throws
  TemporarilyUnavailableError (not a ServerError subclass) with the original
  error as cause; the BffClient session probe error event changes the same way.
  Callers catching ServerError for these cases should check
  TemporarilyUnavailableError or extensions.error === "temporarily_unavailable".

# [0.6.0](https://github.com/udibo/oauth2/compare/0.5.1...0.6.0) (2026-09-24)

### Bug Fixes

- **client:** report a stalled body as unavailable
  ([#41](https://github.com/udibo/oauth2/issues/41))
  ([4fc7345](https://github.com/udibo/oauth2/commit/4fc73451a20e50b597c4974b1dde7c15a941a9d1)),
  closes [#39](https://github.com/udibo/oauth2/issues/39)

### Features

- **testing:** add the AuthRequestStorage contract
  ([#42](https://github.com/udibo/oauth2/issues/42))
  ([183d9a0](https://github.com/udibo/oauth2/commit/183d9a0b3dccb22710fad6f1087a6827923a78cd)),
  closes [#40](https://github.com/udibo/oauth2/issues/40)

## [0.5.1](https://github.com/udibo/oauth2/compare/0.5.0...0.5.1) (2026-09-23)

### Bug Fixes

- **testing:** name the fake tenant by its product
  ([#38](https://github.com/udibo/oauth2/issues/38))
  ([980346c](https://github.com/udibo/oauth2/commit/980346ce7e2b2aa6b1dbfe31ab3c42ceed9fa465))

# [0.5.0](https://github.com/udibo/oauth2/compare/0.4.1...0.5.0) (2026-09-23)

### Bug Fixes

- **server:** close five audit findings in the authorization server
  ([#37](https://github.com/udibo/oauth2/issues/37))
  ([692706f](https://github.com/udibo/oauth2/commit/692706f3c26c48141b6981e67ee8eda067010a15))

### Features

- **client:** claim auth requests atomically and harden client storage and check
  calls ([#35](https://github.com/udibo/oauth2/issues/35))
  ([91e216d](https://github.com/udibo/oauth2/commit/91e216daffd56d20768a47cbf5a47890d9374989))
- **identity:** close identity hardening gaps
  ([#36](https://github.com/udibo/oauth2/issues/36))
  ([1f2a58a](https://github.com/udibo/oauth2/commit/1f2a58af05988438e90c51ca1beb2a3ecc6bcddb))

## [0.4.1](https://github.com/udibo/oauth2/compare/0.4.0...0.4.1) (2026-09-23)

### Bug Fixes

- **server:** refresh the bundled Public Suffix List to 2026-09-22
  ([#30](https://github.com/udibo/oauth2/issues/30))
  ([176c1e4](https://github.com/udibo/oauth2/commit/176c1e4ad67f2ea93bacbf3b3a611f26e8466d68)),
  closes [#3](https://github.com/udibo/oauth2/issues/3)

# [0.4.0](https://github.com/udibo/oauth2/compare/0.3.1...0.4.0) (2026-09-22)

- fix(react)!: keep focus on pending submit buttons
  ([#29](https://github.com/udibo/oauth2/issues/29))
  ([c036820](https://github.com/udibo/oauth2/commit/c036820af059dafdbac228af589cf83826d7bfe2))

### BREAKING CHANGES

- a pending submit button carries aria-disabled="true" instead of disabled and
  no longer matches :disabled; style [data-oauth2-submit][aria-disabled="true"].

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>

## [0.3.1](https://github.com/udibo/oauth2/compare/0.3.0...0.3.1) (2026-09-22)

# [0.3.0](https://github.com/udibo/oauth2/compare/0.2.0...0.3.0) (2026-09-22)

### Features

- **testing:** serve the caller's memberships from the fake tenant
  ([#27](https://github.com/udibo/oauth2/issues/27))
  ([3932416](https://github.com/udibo/oauth2/commit/393241615bc08e2ea683fd308df8db7e0095d482))

# [0.2.0](https://github.com/udibo/oauth2/compare/0.1.0...0.2.0) (2026-09-22)

### Features

- **testing:** add a fake Udibo tenant for testing apps built on one
  ([#26](https://github.com/udibo/oauth2/issues/26))
  ([4e435c4](https://github.com/udibo/oauth2/commit/4e435c4f8c5038641fd439d677e83144b855bc7d))

# [0.1.0](https://github.com/udibo/oauth2/compare/0.0.0...0.1.0) (2026-09-21)

- feat!: preserve authentication event context
  ([be79fc7](https://github.com/udibo/oauth2/commit/be79fc749088794333c8c031b37b66e6fc9656e4))
- feat(hono)!: server-configure the BFF login scope and prompt
  ([03d57f0](https://github.com/udibo/oauth2/commit/03d57f05cc97d7721e4d810cd232a51690e469c9))

### Bug Fixes

- **release:** drop the tarballDir value the npm plugin rejects
  ([#20](https://github.com/udibo/oauth2/issues/20))
  ([969af10](https://github.com/udibo/oauth2/commit/969af103ff9713e843d81c1cce0c161212ca48d9))
- **release:** give the dry run the npm credential too
  ([#22](https://github.com/udibo/oauth2/issues/22))
  ([7da21fd](https://github.com/udibo/oauth2/commit/7da21fd5b66c8c8ff5b5ab90c03c968dd35c8cdd))
- **identity:** re-verify after a lost credential compare-and-set
  ([#6](https://github.com/udibo/oauth2/issues/6))
  ([c473b4d](https://github.com/udibo/oauth2/commit/c473b4dbe3ed86694daf07a63f3732d1aab52d01))
- **release:** stop setup-node seeding a placeholder npm token
  ([#21](https://github.com/udibo/oauth2/issues/21))
  ([4b298da](https://github.com/udibo/oauth2/commit/4b298da6883d373cbf6ea0306528a192c71988e3))

### Features

- **server:** authorize token introspection
  ([#4](https://github.com/udibo/oauth2/issues/4))
  ([f4e82d1](https://github.com/udibo/oauth2/commit/f4e82d141334c28f1a7e79fa5e4fe0498c8ff128))
- **release:** publish the npm artifact alongside the JSR one
  ([#18](https://github.com/udibo/oauth2/issues/18))
  ([569f151](https://github.com/udibo/oauth2/commit/569f151a6cec1f32bd43e928d3c25e6ce3d24384))
- **hono:** redact query values in request logs
  ([#5](https://github.com/udibo/oauth2/issues/5))
  ([3e10d2e](https://github.com/udibo/oauth2/commit/3e10d2e23fe85167281a2859de4b8165ee3ee1b1))

### BREAKING CHANGES

- BFF forwardedParams rejects acr_values and max_age, case-insensitively. Pin
  server-chosen requirements in extraParams.
- Login ignores browser scope and prompt unless explicitly listed in
  forwardedParams. Configure forwardedParams: ["prompt"] to retain
  browser-triggered silent renewal or signup navigation. Scope forwarding
  replaces the configured scope; an empty value falls back.

# Changelog

Release history for `@udibo/oauth2`. See
[the stability policy](docs/stability.md) for pre-1.0 compatibility
expectations.

## Unreleased — 0.1.0 preparation

Initial public package:

- OAuth2 authorization and resource servers with PKCE, refresh-token rotation,
  revocation, introspection, discovery, and device authorization.
- OIDC issuance, signing-key providers, and JWT or introspection token readers.
- Direct clients, a Hono BFF, Hono route adapters, and React bindings/forms.
- App-owned identity flows: signup, login, reset, email verification,
  passwordless, MFA, social/OIDC login, and password-hash migration.
- Development identity provider, examples, starter templates, and storage
  contract suites.

Release hardening:

- Preserve application-supplied authentication context on authorization codes,
  token records, and refresh descendants. Claims hooks receive the credential's
  original event for ID tokens, UserInfo, and JWT access tokens; introspection
  hooks can read it from the token. Custom stores must persist and restore
  `authenticationContext`, and JWT generator wrappers must forward its fourth
  argument. Missing legacy context stays absent. Authorization request parsing
  exposes raw `acrValues`, `maxAge`, and `prompt`; applications own enforcement.
- **Breaking:** reject `acr_values` and `max_age` in BFF `forwardedParams`
  (including mixed-case names). Move each requirement to a fixed value in
  `extraParams` so browser input cannot weaken assurance or freshness.
- Require confidential-client authentication alongside PKCE by default.
- **Breaking:** refuse a public client that presents a client secret. A client
  registered without a secret now fails authentication with `invalid_client`
  (HTTP 401) when a request carries a non-empty `client_secret`, instead of
  being authenticated as a public client. An empty secret — what a `client_id:`
  Basic header decodes to — still counts as presenting none.
  `runClientServiceContractTests` pins the rule and `MemoryClientService`
  implements it, so a consumer relying on the memory fixture's leniency must
  either stop sending the unissued secret or register the client as
  confidential.
- Enforce single-winner refresh rotation and OTP consumption.
- Keep logout and replacement login authoritative during asynchronous refreshes.
- Reject updates that would restore revoked stateful BFF sessions.
- Use atomic credential replacement for automatic password upgrades.
- Require secure OIDC endpoints and reject redirects during provider fetches.
- Include consumer documentation in the JSR payload and verify standalone,
  Windows-path, and Node compatibility.
- Take the Hono BFF's login `scope` and `prompt` from server configuration.
  `/auth/login` no longer reads either off its own query string, so a login link
  can no longer widen the scope a session is minted with or steer the
  authentication ceremony. Both are ordinary names on `HonoBffOptions`
  `extraParams` and `forwardedParams` now: pin a prompt with
  `extraParams: { prompt: "login" }`, set the scope with `HonoBffOptions.scope`
  (pinning `scope` in `extraParams` beside it is refused), and restore a
  browser-chosen value by listing the name in `forwardedParams`. Applications
  whose SPA starts a silent renew at `/auth/login?prompt=none` must add
  `forwardedParams: ["prompt"]` for it to keep working.
