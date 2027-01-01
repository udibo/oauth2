# Changelog

## 0.13.0

- feat: choose how sign-in connectors send the client secret in every port (#1968)

## 0.12.1

- fix(java,ruby,python): serve cached signing keys while one request refreshes them (#1952)

## 0.12.0

- fix!: keep an empty granted scope apart from an absent one (#1937)
- refactor(php,ruby): remove unused code and share copied logic (#1929)

## 0.11.0

- fix!: wrap the complete device verification link (#1924)

## 0.10.2

- fix(server): refresh the bundled Public Suffix List (#1920)

## 0.10.1

- fix(identity): use a fixed mixed password budget in Ruby (#1903)

## 0.10.0

- feat(identity): stage Argon2id and PBKDF2 password migration in Ruby (#1897)
- docs: explain the Go, Python and Ruby upgrade tools (#1879)

## 0.9.0

- fix!: require PKCE or an authenticated OpenID Connect nonce for authorization codes (#1854)

## 0.8.0

- fix!: require expiry by default for signed token exchange subjects (#1855)
- fix(ruby)!: wrap held session identifiers (#1859)
- fix(ruby)!: keep up to 1,000 pending sign-ins per client store (#1868)

## 0.7.0

- fix(ruby)!: preserve the refresh grant across narrower access requests (#1846)
- refactor(ruby)!: label durations in seconds and reject legacy options (#1841)
- feat(ruby)!: scope listeners, resolve resource servers and hide internal fixtures (#1834)

## 0.6.4

- fix: retain permission check refusal metadata across seven clients (#1767)
- fix: name the required CSRF header and sign-in guide on session requests (#1802)

## 0.6.3

- fix: align logout timing and replay retention with shared defaults (#1799)

## 0.6.2

- fix: align client token time handling with shared defaults (#1797)

## 0.6.1

- fix: omit previously empty metadata arrays except response_types_supported (#1786)

## 0.6.0

- fix: finish sign-out when the provider omits its revocation endpoint (#1784)
- fix: return invalid_request instead of invalid_grant for refused exchange tokens (#1777)
- feat: offer ES256 and RS256 in development identity providers (#1762)
- fix: explain ID token issuer mismatches and future timestamps after verification (#1779)
- fix: reclaim expired Ruby sign-ins and sessions before live entries (#1780)
- fix: read a DPoP-bound token back before issuing it in Go, Ruby and PHP (#1775)

## Compatibility notes

- Discovery documents previously returned empty arrays for some configured lists. They now omit empty arrays (RFC 8414 §3.2). The required `response_types_supported` list stays present even when empty for client compatibility (RFC 8414 §2).
- Token exchange now returns `invalid_request` instead of `invalid_grant` for rejected subject or actor tokens (RFC 8693 §2.2.2). Resource and audience failures still return `invalid_target`.

## 0.5.2

Discord sign-in failed from October 14, 2026, when [Discord began sending the callback issuer](https://docs.discord.com/developers/change-log).
Version 0.5.2 fixes sign-in by checking `iss=https://discord.com` and using S256 PKCE.
Restart any sign-in begun before upgrading.

- fix: redirect to provider logout even after the local session expires in Go, PHP and Ruby (#1719)
- perf: reuse Ruby verification keys within each fetched JWKS (#1758)
- fix: return invalid_grant when a replay revokes a token before its read-back (#1721)
- fix: validate the Discord callback issuer and use S256 PKCE in all eight languages (#1718)

## 0.5.1

- fix(ruby): identify an unregistered redirect URI during sign-in (#1744)

## 0.5.0

- feat(ruby): bind authorization codes to dpop_jkt (#1656)
- feat(ruby): add Microsoft sign-in (#1649)

## 0.4.0

- feat: enforce dpop_jkt in TypeScript, storage only in Ruby and PHP (#1638)
- test: drop duplicate and junk tests in every language (#1632)
- docs: link sign-up and stop pinning old releases (#1626)

## 0.3.1

- fix: agree on request and key fetch timeouts (#826)

## 0.3.0

- feat: verify ML-DSA ID tokens in the Rust, Python, Java and Ruby clients (#1613)

## 0.2.2

- fix(server): refresh the Public Suffix List in every language (#1611)

## 0.2.1

- fix: align BFF proxy responses and session replacement across ports (#1604)
- docs(ruby): use the published 0.2 gems in setup examples (#1570)

## 0.2.0

- feat(identity): accept related passkey origins and *.localhost callbacks (#1547)

## 0.1.3

- fix(identity): spend the same PBKDF2 work on legacy and current password checks (#1540)

## 0.1.2

- fix(identity): hold invalid sign-in code checks to the failed sign-in floor (#1539)

## 0.1.1

- fix(identity): record an attempt when no sign-in code is active (#1541)
- docs(ruby): link gems to executable guides (#1504)
- docs(ruby): test Rails and server-side PKCE (#1490)

## 0.1.0

- ci(ruby): switch to published udibo-http_error and allow manual release runs (#1475)
- fix: close security review findings in the C#, PHP and Ruby ports (#1473)
- feat(ruby): bound opt-in caching of active introspection answers (#1418)
- feat(ruby): check authorization server authority on Rack and Rails (#1315)
- feat(ruby): share resource protection across Rack and Rails (#1307)
- fix(ruby): enforce OIDC budgets and bind claims to authentication context (#1305)
- feat(ruby): add a same-origin BFF client for server-rendered applications (#1300)
- feat(ruby): resolve one validated authorization server per request (#1299)
- feat(ruby): protect local resources from browser and issuer routes (#1295)
- feat(ruby): isolate pending browser sign-ins behind a request factory (#1294)
- feat(ruby): expose the shared tenant contract to application tests (#1291)
- feat(ruby): mount bounded identity forms through Rack (#1289)
- fix(ruby): render logout results in the development provider (#1287)
- fix(ruby): apply family expiry before signing grant credentials (#1284)
- fix(ruby): constrain delegation by both tokens and the resource policy (#1282)
- feat(ruby): verify issuer on error callbacks and expose the BFF error hook (#1280)
- fix(ruby): stop legacy authentication at the first recognized format (#1278)
- feat(ruby): expose the external identity provider protocol (#1276)
- feat(ruby): expose single-use link and email code services (#1274)
- fix(ruby): require BFF logout replay checks and validate browser routes (#1272)
- feat(ruby): add BFF session fixtures to the testing gem (#1270)
- feat(ruby): rotate BFF cookie keys and bound encrypted records (#1268)
- feat(ruby): expose session persistence and honor store lifetimes (#1267)
- fix(ruby): restrict BFF request headers to the forwarding allowlist (#1262)
- feat(ruby): bind logout decisions to the current browser session (#1261)
- fix(ruby): revoke the successor when a rotated refresh token is revoked (#1259)
- feat(ruby): expose endpoint tables and issuer-restricted local transport (#1258)
- feat(ruby): expose request client authentication for extension endpoints (#1257)
- feat(ruby): apply scope policy before consent and support interactive responses (#1255)
- fix(ruby): require recorded authentication time for max_age (#1252)
- feat(ruby): expose discovery limits and network refusal errors (#1250)
- feat(ruby): validate external sign-in records across storage boundaries (#1249)
- feat(ruby): redact query values in Rack access logs (#1248)
- feat(ruby): deliver session events after releasing the client lock (#1246)
- feat(ruby): handle client sessions, background renewal and logout (#1244)
- feat(ruby): expose caller-managed code and refresh exchanges (#1242)
- feat(ruby): share DPoP proof signing with standalone HTTP clients (#1241)
- feat(ruby): cache and renew Apple client assertions (#1237)
- feat(ruby): bind sign-in links and wrap email delivery URLs (#1236)
- feat(ruby): add new-password policy and provider checks (#1233)
- feat(ruby): issue signed access tokens through generators and check token sizes (#1232)
- feat(ruby): sign with current keys and publish previous verification keys (#1231)
- feat(ruby): expose PKCE and authenticated JSON helpers (#1229)
- fix(ruby): reject redaction markers before credential lookups (#1227)
- feat(ruby): guard login continuations and bound BFF return paths (#1226)
- feat(ruby): distinguish permission and scope failures in API authorization (#1225)
- feat(ruby): round trip pending sign-ins across storage handles (#1223)
- feat(ruby): separate access and refresh storage for direct clients (#1221)
- fix(ruby): redact Active Support JSON and guard secret serialization (#1216)
- feat(ruby): schedule device grants and introspect wrapped tokens (#1215)
- feat(ruby): verify API credentials with JWKS and introspection readers (#1212)
- fix(ruby): preserve literal UTF-8 when decoding form bodies (#1210)
- docs(ruby): run the complete guide set and an Active Record contract example (#1207)
- fix(ruby): connect hosted sign-in and permission samples to the test double (#1204)
- feat(ruby): add a memory server and test passkey authenticator (#1203)
- feat(ruby): test hosted-service integrations with FakeTenant (#1198)
- feat(ruby): serve the development identity provider from the testing gem (#1193)
- feat(ruby): generate signing keys and rotate private key sets atomically (#1192)
- feat(ruby): mount core handlers in Rails and protect controller actions (#1189)
- test(ruby): exercise held claims, rollback and independent store handles (#1184)
- feat(ruby): verify permission answers against the requested resource (#1181)
- test(ruby): check user-scoped session listing and revocation (#1179)
- feat(ruby): guard BFF session refreshes with scoped leases (#1178)
- feat(ruby): consume authorization state through atomic storage handles (#1176)
- feat(ruby): verify external sign-in and run the full identity suite (#1172)
- feat(ruby): verify WebAuthn ceremonies and store passkeys atomically (#1169)
- feat(ruby): add identity services, mail flows and atomic MFA (#1165)
- feat(ruby): add identity password and authenticator primitives (#1157)
- feat(ruby): add BFF sessions, proxy and verified back-channel logout (#1155)
- feat(ruby): serve OAuth and OpenID requests and check both TypeScript pairings (#1152)
- feat(ruby): add the direct client and replay the shared client suite (#1150)
- feat(ruby): add Rack conversion and bounded Net::HTTP transport (#1145)
- feat(ruby): validate resource indicators, network addresses and redirects (#1143)
- feat(ruby): store tokens and exchange, rotate and revoke atomically (#1141)
- feat(ruby): coordinate approval and consumption across both device code indexes (#1138)
- feat(ruby): claim DPoP proof keys atomically (#1135)
- feat(ruby): separate token generation and lifetime policy (#1134)
- feat(ruby): store authorization codes by digest and claim atomically (#1133)
- feat(ruby): add client and user service contracts and memory fixtures (#1131)
- feat(ruby): coalesce discovery loads and run cache contracts (#1130)
- feat(ruby): sign and verify compact JWTs and check access-token claims (#1128)
- feat(ruby): lay out four gems and implement initial protocol values (#1104)
