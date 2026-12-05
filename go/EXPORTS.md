# TypeScript to Go export map

| TypeScript | Go |
| --- | --- |
| OAuth2Error and specific OAuth error classes | Error, ErrorOptions, NewError |
| toOAuth2Error, isOAuth2Error | ProtocolError, errors.As |
| oauth2ErrorResponse, Problem Details response | Error.Write with OAuthFormat or ProblemDetailsFormat |
| TokenReaderInterface, TokenStore, AuthorizationCodeTokenStore, DeviceCodeTokenStore, RefreshTokenStore | TokenReader, TokenStore and the three corresponding grant-specific Go interfaces |
| MemoryTokenStore, MemoryAuthorizationCodeService, MemoryDeviceAuthorizationService | MemoryTokenStore with model lookups and atomic code and device indexes |
| CodeExchange, DeviceAuthorizationKey | CodeExchange, SettleCodeExchange and DeviceKey constructed by ByDeviceCode or ByUserCode |
| TokenPolicy, defaultTokenPolicy | TokenPolicy, NewDefaultTokenPolicy |
| TokenGenerator, opaqueTokenGenerator | TokenGenerator, OpaqueTokenGenerator |
| ClientInterface and user model | Client.ClientID(), User.UserID(), GrantSubject.Subject() |
| Clock, systemClock | Clock, time.Now supplied by the application |
| Expiry checks | StoredExpired, JWTExpired |
| BasicScope parser | ParseScope |
| encodeBasicAuth, parseBasicAuth, tryParseBasicAuth | BasicAuth, ParseBasicAuth |
| PKCE S256 challenge and verifier helpers | S256Challenge, NewVerifier, ValidVerifier |
| DiscoveryCache, MemoryDiscoveryCache | DiscoveryCache, MemoryDiscoveryCache, NewMemoryDiscoveryCache |
| DpopReplayStore, MemoryDpopReplayStore | DPoPReplayStore, MemoryDPoPReplayStore, NewMemoryDPoPReplayStore |
| runDiscoveryCacheContractTests, runDpopReplayStoreContractTests | contracttest.DiscoveryCache, contracttest.DPoPReplayStore |
| deriveSealKey, seal, unseal | oauthcrypto.DeriveSealKey, SealKey.Seal and SealKey.Open |
| PBKDF2 password hashing, JWK thumbprints | oauthcrypto.PasswordHash and oauthcrypto.JWKThumbprint |
| DirectClient discovery, client credentials and introspection | NewDirectClient, DirectClient.ClientCredentialsToken, DirectClient.Introspect |
| IntrospectionTokenReader, ResourceServer bearer middleware | IntrospectionTokenReader.GetToken, BearerHandler, RequestToken |
| DirectClient.login, handleAuthorizationCallback, refresh, revoke and request | DirectClient.Authorize, AuthorizationRequest.Callback, DirectClient.Refresh, Revoke and DoBearer |
| JwksTokenReader, RS256 compact signing | NewJWKSTokenReader, JWKSTokenReader.GetToken, oauthcrypto.SignRS256 |
| DPoP client and resource proof verification | DPoPKey, DPoPVerifier, DPoPHandler and DirectClient.DoResource |
| AuthorizationServer, ClientCredentialsGrant, authenticateRequestClient | NewAuthorizationServer, ClientCredentialsGrant and AuthenticateClient |

## Pending export groups

| Reference area | Tracking issue |
| --- | --- |
| Core models, token services and remaining crypto helpers | #421, #422 |
| Remaining store contract runners | #423 |
| Direct client and DPoP | #424 |
| Resource server, JWKS and introspection readers | #425 |
| Authorization server and grants | #427, #428 |
| Identity, external providers, MFA, migration, passkeys | #430, #431 |
| Server-side BFF and its test helpers | #432 |
| CLI utilities and final export-by-export audit | #434 |

The Go server adapters use net/http. Browser storage, React components, and JavaScript framework bindings are specific to the TypeScript package.
