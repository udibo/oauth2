# Shared suites

| File | Replay |
| --- | --- |
| `../spec/bff.yaml` | ProtocolCases.BrowserDefaults |
| `../spec/check.yaml` | PermissionCases.Answers |
| `../spec/defaults.yaml` | ProtocolCases.DefaultValues |
| `../spec/endpoints.yaml` | ProtocolCases.EndpointDefinitions |
| `../spec/errors.yaml` | ProtocolCases.ErrorCatalog |
| `../spec/exchange.yaml` | ExchangeMatrix.CodeOutcomesAsync |
| `../spec/expiry.yaml` | ProtocolCases.ExpiryRules |
| `../spec/identity.yaml` | ProtocolCases.IdentityCatalog |
| `../spec/metadata.yaml` | ProtocolCases.MetadataFields |
| `../spec/passkeys.yaml` | ProtocolCases.PasskeyPolicy |
| `../spec/presence.yaml` | ProtocolCases.PresenceForms |
| `../spec/scope.yaml` | ProtocolCases.ScopeChecks |
| `../spec/text.yaml` | ProtocolCases.TextRules |
| `../conformance/vectors/basic-auth.json` | Credentials.BasicVectors |
| `../conformance/vectors/bff-auth-request-cookie.json` | BffCookiesTests.Pending |
| `../conformance/vectors/bff-cookie-header.json` | BffCookiesTests.Headers |
| `../conformance/vectors/bff-proxy-url.json` | BffProxyCases.ForwardingTargets |
| `../conformance/vectors/bff-session-cookie.json` | CookieSessionTests.SharedSessions |
| `../conformance/vectors/check-answer.json` | PermissionCases.Answers |
| `../conformance/vectors/error-responses.json` | ProtocolCases.ErrorResponses |
| `../conformance/vectors/grant-type.json` | ProtocolCases.GrantTypes |
| `../conformance/vectors/jwk-thumbprint.json` | CryptoVectors.Thumbprints |
| `../conformance/vectors/jws.json` | CryptoVectors.Jws |
| `../conformance/vectors/legacy-password-hashes.json` | MigrationVectors.LegacyHashCases |
| `../conformance/vectors/passkey-authenticator-data.json` | PasskeyVectors.AuthenticatorBytes |
| `../conformance/vectors/passkey-ceremonies.json` | PasskeyVectors.Ceremonies |
| `../conformance/vectors/pbkdf2.json` | CryptoVectors.Passwords |
| `../conformance/vectors/phc.json` | MigrationVectors.PhcCases |
| `../conformance/vectors/pkce.json` | Credentials.PkceVectors |
| `../conformance/vectors/private-address.json` | NetworkVectors.Addresses |
| `../conformance/vectors/recovery-codes.json` | MfaVectors.RecoveryCases |
| `../conformance/vectors/redirect-uri.json` | NetworkVectors.Redirects |
| `../conformance/vectors/resource-indicator.json` | NetworkVectors.Resources |
| `../conformance/vectors/scope.json` | Values.ScopeVectors |
| `../conformance/vectors/seal.json` | CryptoVectors.SealedValues |
| `../conformance/vectors/text.json` | ProtocolCases.TextRules |
| `../conformance/vectors/totp.json` | MfaVectors.TotpCases |

Signed subjects in `../conformance/vectors/subject-expiry.json` are replayed in `DelegationCallbacks.SignedSubjectExpiry`.
