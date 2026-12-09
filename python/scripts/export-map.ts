// Build the Python export inventory from the public TypeScript declarations
// that the reference documentation and the Rust and Go export maps use.
//
// `implemented` maps a TypeScript export to its Python API. Write Python names
// in backticks, fully qualified (`udibo.oauth2.Scope`): tests/test_exports.py
// imports every backticked `udibo.` name in an Available row, so a renamed or
// removed Python name fails CI.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { publicSymbols, type PublicSymbol } from "../../typescript/scripts/_exports.ts";

const implemented: Record<string, string> = {
  AccessDeniedError: "`udibo.oauth2.AccessDeniedError`",
  AccessTokenExtensions: "`udibo.oauth2.server.AccessTokenExtensions`",
  AccessTokenFormat: "`udibo.oauth2.AccessTokenFormat`",
  AccessTokenRequest: "`udibo.oauth2.server.AccessTokenRequest`",
  AccountSelectionRequiredError: "`udibo.oauth2.AccountSelectionRequiredError`",
  ActorClaim: "`udibo.oauth2.ActorClaim`",
  AuthenticatedContext: "udibo.oauth2.server.AuthenticatedContext",
  AuthenticatedEvent: "`udibo.oauth2.client.AuthenticatedEvent`",
  AuthenticationContext: "`udibo.oauth2.AuthenticationContext`",
  AuthenticationRequest: "`udibo.oauth2.AuthenticationRequest`",
  Authorization: "udibo.oauth2.Authorization",
  AuthorizationCallbackResult: "`udibo.oauth2.client.AuthorizationCallbackResult`",
  AuthorizationCode: "`udibo.oauth2.AuthorizationCode`",
  AuthorizationCodeService: "`udibo.oauth2.server.AuthorizationCodeService`",
  AuthorizationCodeServiceContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.AuthorizationCodeServiceContract`",
  AuthorizationCodeServiceDefaults: "`udibo.oauth2.server.AuthorizationCodeServiceDefaults`",
  authorizationCodeServiceDefaults: "`udibo.oauth2.server.authorization_code_service_defaults`",
  AuthorizationCodeServiceDefaultsOptions: "keyword arguments of `udibo.oauth2.server.authorization_code_service_defaults`",
  AuthorizationCodeTokenStore: "`udibo.oauth2.server.AuthorizationCodeTokenStore`",
  AuthorizationFailure: "udibo.oauth2.AuthorizationFailure",
  authorizationFromClaims: "udibo.oauth2.authorization_from_claims",
  AuthorizationInit: "keyword arguments of `udibo.oauth2.Authorization`",
  AuthorizationPendingError: "`udibo.oauth2.AuthorizationPendingError`",
  AuthorizationRedirect: "`udibo.oauth2.client.AuthorizationRedirect`",
  AuthorizationServerEndpoints: "`udibo.oauth2.client.AuthorizationServerEndpoints`",
  AuthorizationServerMetadata: "`udibo.oauth2.AuthorizationServerMetadata`",
  AuthorizedRequest: "arguments of `udibo.oauth2.client.DirectClient.get_authorization_headers`",
  AuthorizeParameters: "`udibo.oauth2.AuthorizeParameters`",
  AuthRequestRecord: "`udibo.oauth2.client.AuthRequestRecord`",
  AuthRequestStorage: "`udibo.oauth2.client.AuthRequestStorage`",
  AuthRequestStorageContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.AuthRequestStorageContract`",
  base64urlDecode: "`udibo.oauth2.crypto.base64url_decode`",
  base64urlEncode: "`udibo.oauth2.crypto.base64url_encode`",
  BaseLoginOptions: "keyword arguments of `udibo.oauth2.client.OAuth2Client.login`",
  BasicAuth: "`udibo.oauth2.BasicAuth`",
  BEARER_TOKEN: "udibo.oauth2.server.BEARER_TOKEN",
  ChallengeMethod: "`udibo.oauth2.pkce.ChallengeMethod`",
  ChallengeMethods: "a mapping of names to `udibo.oauth2.pkce.ChallengeMethod`",
  challengeMethods: "`udibo.oauth2.pkce.CHALLENGE_METHODS`",
  checkPermissions: "`udibo.oauth2.client.check_permissions`",
  CheckPermissionsOptions: "keyword arguments of `udibo.oauth2.client.check_permissions`",
  CheckPermissionsResult: "`udibo.oauth2.client.CheckPermissionsResult`",
  checkRedirectUriPattern: "`udibo.oauth2.server.check_redirect_uri_pattern`",
  CheckResource: "`udibo.oauth2.client.CheckResource`",
  Client: "`udibo.oauth2.Client`",
  ClientCredentials: "`udibo.oauth2.ClientCredentials`",
  ClientService: "`udibo.oauth2.server.ClientService`",
  ClientServiceContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.ClientServiceContract`",
  Clock: "`udibo.oauth2.Clock`",
  CODE_VERIFIER_MAX_LENGTH: "`udibo.oauth2.pkce.CODE_VERIFIER_MAX_LENGTH`",
  CODE_VERIFIER_MIN_LENGTH: "`udibo.oauth2.pkce.CODE_VERIFIER_MIN_LENGTH`",
  CODE_VERIFIER_PATTERN: "`udibo.oauth2.pkce.CODE_VERIFIER_PATTERN`",
  CodeExchange: "`udibo.oauth2.server.CodeExchange`",
  CodeExchangeBarriers: "`udibo.oauth2.testing.contract.CodeExchangeBarriers`",
  CodeExchangeContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.CodeExchangeContract`",
  CodeExchangeContractServices: "`udibo.oauth2.testing.contract.CodeExchangeServices`",
  CombinedTokenReader: "udibo.oauth2.server.CombinedTokenReader",
  CombinedTokenReaderOptions: "keyword arguments of `udibo.oauth2.server.CombinedTokenReader`",
  ConsentRequiredError: "`udibo.oauth2.ConsentRequiredError`",
  ContractTokenStore: "`udibo.oauth2.testing.contract.ContractTokenStore`",
  createDpopProof: "`udibo.oauth2.client.create_dpop_proof`",
  DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES: "`udibo.oauth2.client.DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES`",
  DEFAULT_DISCOVERY_TTL_MS: "`udibo.oauth2.client.DEFAULT_DISCOVERY_TTL` (a `timedelta`)",
  DEFAULT_MAX_RETURN_TO_LENGTH: "`udibo.oauth2.url.DEFAULT_MAX_RETURN_TO_LENGTH`",
  defaultTokenPolicy: "`udibo.oauth2.server.default_token_policy`",
  DefaultTokenPolicyOptions: "keyword arguments of `udibo.oauth2.server.default_token_policy`",
  deriveSealKey: "`udibo.oauth2.crypto.derive_seal_key`",
  DeviceAuthorization: "`udibo.oauth2.DeviceAuthorization`",
  DeviceAuthorizationKey: "`udibo.oauth2.server.DeviceAuthorizationKey`",
  deviceAuthorizationKey: "`udibo.oauth2.server.device_authorization_key`",
  DeviceAuthorizationOptions: "keyword arguments of `udibo.oauth2.client.DirectClient.start_device_authorization`",
  DeviceAuthorizationResponse: "`udibo.oauth2.DeviceAuthorizationResponse`",
  DeviceAuthorizationService: "`udibo.oauth2.server.DeviceAuthorizationService`",
  DeviceAuthorizationServiceContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.DeviceAuthorizationServiceContract`",
  DeviceCodeExchangeBarriers: "`udibo.oauth2.testing.contract.DeviceCodeExchangeBarriers`",
  DeviceCodeExchangeContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.DeviceCodeExchangeContract`",
  DeviceCodeExchangeContractServices: "`udibo.oauth2.testing.contract.DeviceCodeExchangeServices`",
  DeviceCodeTokenStore: "`udibo.oauth2.server.DeviceCodeTokenStore`",
  DirectClient: "`udibo.oauth2.client.DirectClient`",
  DirectClientOptions: "keyword arguments of `udibo.oauth2.client.DirectClient`",
  DiscoveryCache: "`udibo.oauth2.client.DiscoveryCache`",
  DiscoveryCacheContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.DiscoveryCacheContract`",
  DiscoveryCacheEntry: "`udibo.oauth2.client.DiscoveryCacheEntry`",
  DPOP_SIGNING_ALGORITHMS: "udibo.oauth2.server.DPOP_SIGNING_ALGORITHMS",
  DPOP_TOKEN: "udibo.oauth2.server.DPOP_TOKEN",
  DpopKey: "`udibo.oauth2.client.DpopKey`",
  DpopNonceOptions: "udibo.oauth2.server.DpopNonceOptions",
  DpopOptions: "udibo.oauth2.server.DpopOptions",
  DpopProof: "udibo.oauth2.server.DpopProof",
  DpopProofClaims: "`udibo.oauth2.client.DpopProofClaims`",
  DpopProofTarget: "udibo.oauth2.server.DpopProofTarget",
  DpopReplayStore: "`udibo.oauth2.server.DpopReplayStore`",
  DpopReplayStoreContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.DpopReplayStoreContract`",
  DpopTokenStorageContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.DpopTokenStorageContract`",
  encodeBasicAuth: "`udibo.oauth2.encode_basic_auth`",
  epochSeconds: "`udibo.oauth2.clock.epoch_seconds`",
  ErrorEvent: "`udibo.oauth2.client.ErrorEvent`",
  ErrorResponse: "the dict from `udibo.oauth2.OAuth2Error.to_oauth2_dict`",
  ExchangeOptions: "keyword arguments of `udibo.oauth2.client.DirectClient.exchange_authorization_code`",
  ExchangeResult: "`udibo.oauth2.client.ExchangeResult`",
  ExpiredTokenError: "`udibo.oauth2.ExpiredTokenError`",
  generateCodeChallenge: "`udibo.oauth2.pkce.s256_challenge`",
  generateCodeVerifier: "`udibo.oauth2.pkce.generate_code_verifier`",
  generateDpopKey: "`udibo.oauth2.client.generate_dpop_key`",
  generateState: "`udibo.oauth2.pkce.generate_state`",
  getChallengeMethod: "`udibo.oauth2.pkce.get_challenge_method`",
  InsufficientPermissionsError: "`udibo.oauth2.InsufficientPermissionsError`",
  InsufficientScopeError: "`udibo.oauth2.InsufficientScopeError`",
  InteractionRequiredError: "`udibo.oauth2.InteractionRequiredError`",
  IntrospectionResponse: "`udibo.oauth2.IntrospectionResponse`",
  IntrospectionResult: "`udibo.oauth2.IntrospectionResponse`",
  IntrospectionTokenReader: "udibo.oauth2.server.IntrospectionTokenReader",
  IntrospectionTokenReaderOptions: "keyword arguments of `udibo.oauth2.server.IntrospectionTokenReader`",
  InvalidClientError: "`udibo.oauth2.InvalidClientError`",
  InvalidDpopProofError: "`udibo.oauth2.InvalidDpopProofError`",
  InvalidGrantError: "`udibo.oauth2.InvalidGrantError`",
  InvalidRequestError: "`udibo.oauth2.InvalidRequestError`",
  InvalidScopeError: "`udibo.oauth2.InvalidScopeError`",
  InvalidTargetError: "`udibo.oauth2.InvalidTargetError`",
  InvalidTokenError: "`udibo.oauth2.InvalidTokenError`",
  isLocalOAuth2Error: "`udibo.oauth2.is_local_oauth2_error`",
  isOAuth2Error: "isinstance with `udibo.oauth2.OAuth2Error`",
  IsPublicSuffix: "`udibo.oauth2.server.IsPublicSuffix`",
  isPublicSuffix: "`udibo.oauth2.server.public_suffix.is_public_suffix`",
  isRedirectUriPattern: "`udibo.oauth2.server.is_redirect_uri_pattern`",
  isSecretPlaceholder: "`udibo.oauth2.is_secret_placeholder`",
  isUpstreamOAuth2Error: "`udibo.oauth2.is_upstream_error`",
  JwksTokenReader: "udibo.oauth2.server.JwksTokenReader",
  JwksTokenReaderOptions: "keyword arguments of `udibo.oauth2.server.JwksTokenReader`",
  JwtAccessTokenClaims: "udibo.oauth2.server.JwtAccessTokenClaims",
  LockoutRecord: "`udibo.oauth2.identity.LockoutRecord`",
  LockoutStore: "`udibo.oauth2.identity.LockoutStore`",
  LockoutStoreContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.LockoutStoreContract`",
  LoggedOutEvent: "`udibo.oauth2.client.LoggedOutEvent`",
  loginContinuation: "`udibo.oauth2.url.login_continuation`",
  LoginContinuationOptions: "keyword arguments of `udibo.oauth2.url.login_continuation`",
  LoginOptions: "keyword arguments of `udibo.oauth2.client.DirectClient.login`",
  LoginRedirect: "`udibo.oauth2.client.LoginRedirect`",
  LoginRequiredError: "`udibo.oauth2.LoginRequiredError`",
  LogoutOptions: "keyword arguments of `udibo.oauth2.client.DirectClient.logout`",
  LogoutRedirect: "`udibo.oauth2.client.LogoutRedirect`",
  ManualClock: "`udibo.oauth2.testing.ManualClock`",
  matchRedirectUri: "`udibo.oauth2.server.match_redirect_uri`",
  MemoryAuthorizationCodeService: "`udibo.oauth2.testing.MemoryAuthorizationCodeService`",
  MemoryAuthorizationCodeServiceOptions: "keyword arguments of `udibo.oauth2.testing.MemoryAuthorizationCodeService`",
  MemoryAuthRequestStorage: "`udibo.oauth2.client.MemoryAuthRequestStorage`",
  MemoryAuthRequestStorageOptions: "keyword arguments of `udibo.oauth2.client.MemoryAuthRequestStorage`",
  MemoryClientService: "`udibo.oauth2.testing.MemoryClientService`",
  MemoryClientServiceOptions: "keyword arguments of `udibo.oauth2.testing.MemoryClientService`",
  MemoryDeviceAuthorizationService: "`udibo.oauth2.testing.MemoryDeviceAuthorizationService`",
  MemoryDeviceAuthorizationServiceOptions: "keyword arguments of `udibo.oauth2.testing.MemoryDeviceAuthorizationService`",
  MemoryDiscoveryCache: "`udibo.oauth2.client.MemoryDiscoveryCache`",
  MemoryDiscoveryCacheOptions: "keyword arguments of `udibo.oauth2.client.MemoryDiscoveryCache`",
  MemoryDpopReplayStore: "`udibo.oauth2.server.MemoryDpopReplayStore`",
  MemoryLockoutStore: "`udibo.oauth2.identity.MemoryLockoutStore`",
  MemoryLockoutStoreOptions: "keyword arguments of `udibo.oauth2.identity.MemoryLockoutStore`",
  MemoryMfaStore: "`udibo.oauth2.identity.MemoryMfaStore`",
  MemoryOtpStore: "`udibo.oauth2.identity.MemoryOtpStore`",
  MemoryPasskeyChallengeStore: "`udibo.oauth2.identity.MemoryPasskeyChallengeStore`",
  MemoryPasskeyStore: "`udibo.oauth2.identity.MemoryPasskeyStore`",
  MemoryRateLimitStore: "`udibo.oauth2.identity.MemoryRateLimitStore`",
  MemoryRefreshTokenStorage: "`udibo.oauth2.client.MemoryRefreshTokenStorage`",
  MemoryTokenFlowStore: "`udibo.oauth2.identity.MemoryTokenFlowStore`",
  MemoryTokenStorage: "`udibo.oauth2.client.MemoryTokenStorage`",
  MemoryTokenStore: "`udibo.oauth2.testing.MemoryTokenStore`",
  MemoryTokenStoreOptions: "keyword arguments of `udibo.oauth2.testing.MemoryTokenStore`",
  MemoryUserService: "`udibo.oauth2.testing.MemoryUserService`",
  MemoryUserServiceOptions: "keyword arguments of `udibo.oauth2.testing.MemoryUserService`",
  MfaStore: "`udibo.oauth2.identity.MfaStore`",
  MfaStoreContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.MfaStoreContract`",
  MfaTotpRecord: "`udibo.oauth2.identity.MfaTotpRecord`",
  OAuth2Client: "`udibo.oauth2.client.OAuth2Client`",
  OAuth2ClientEvent: "`udibo.oauth2.client.OAuth2ClientEvent`",
  OAuth2ClientEventListener: "`udibo.oauth2.client.OAuth2ClientEventListener`",
  OAuth2Error: "`udibo.oauth2.OAuth2Error`",
  OAuth2ErrorCode: "`udibo.oauth2.ErrorCode`",
  OAuth2ErrorOptions: "keyword arguments of `udibo.oauth2.OAuth2Error`",
  opaqueTokenGenerator: "`udibo.oauth2.server.opaque_token_generator`",
  OrganizationContext: "udibo.oauth2.OrganizationContext",
  OrganizationMatch: "udibo.oauth2.OrganizationMatch",
  OrganizationRequirement: "udibo.oauth2.OrganizationRequirement",
  OtpRecord: "`udibo.oauth2.identity.OtpRecord`",
  OtpStore: "`udibo.oauth2.identity.OtpStore`",
  OtpStoreContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.OtpStoreContract`",
  parseBasicAuth: "`udibo.oauth2.parse_basic_auth`",
  Passkey: "`udibo.oauth2.identity.Passkey`",
  PasskeyAddResult: "`udibo.oauth2.identity.PasskeyAddResult`",
  PasskeyChallenge: "`udibo.oauth2.identity.PasskeyChallenge`",
  PasskeyChallengeStore: "`udibo.oauth2.identity.PasskeyChallengeStore`",
  PasskeyChallengeStoreContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.PasskeyChallengeStoreContract`",
  PasskeyStore: "`udibo.oauth2.identity.PasskeyStore`",
  PasskeyStoreContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.PasskeyStoreContract`",
  PasskeyUse: "`udibo.oauth2.identity.PasskeyUse`",
  PollDeviceTokenOptions: "keyword arguments of `udibo.oauth2.client.DirectClient.poll_device_token`",
  PrivateNetworkRefusedError: "`udibo.oauth2.client.PrivateNetworkRefusedError`",
  publicSuffixListInfo: "`udibo.oauth2.server.public_suffix.PUBLIC_SUFFIX_LIST_INFO`",
  randomToken: "`udibo.oauth2.crypto.random_token`",
  RateLimitStore: "`udibo.oauth2.identity.RateLimitStore`",
  RateLimitStoreContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.RateLimitStoreContract`",
  RedirectUriPatternRule: "`udibo.oauth2.server.RedirectUriPatternRule`",
  RedirectUriPatternViolation: "`udibo.oauth2.server.RedirectUriPatternViolation`",
  RefreshExchangeOptions: "keyword arguments of `udibo.oauth2.client.DirectClient.exchange_refresh_token`",
  RefreshToken: "`udibo.oauth2.RefreshToken`",
  RefreshTokenRequest: "`udibo.oauth2.server.RefreshTokenRequest`",
  RefreshTokenStorage: "`udibo.oauth2.client.RefreshTokenStorage`",
  RefreshTokenStore: "`udibo.oauth2.server.RefreshTokenStore`",
  RequestNotSupportedError: "`udibo.oauth2.RequestNotSupportedError`",
  RequestUriNotSupportedError: "`udibo.oauth2.RequestUriNotSupportedError`",
  RequireConditions: "udibo.oauth2.RequireConditions",
  ResourcePolicy: "`udibo.oauth2.server.ResourcePolicy`",
  ResourcePolicyContext: "`udibo.oauth2.server.ResourcePolicyContext`",
  ResourceServer: "udibo.oauth2.server.ResourceServer",
  ResourceServerContext: "udibo.oauth2.server.ResourceServerContext",
  ResourceServerOptions: "keyword arguments of `udibo.oauth2.server.ResourceServer`",
  ResourceServerServices: "udibo.oauth2.server.ResourceServerServices",
  restoreAuthRequestRecord: "`udibo.oauth2.client.restore_auth_request_record`",
  restoreTokenBundle: "`udibo.oauth2.client.restore_token_bundle`",
  RotationTokenStore: "`udibo.oauth2.testing.contract.ContractTokenStore`",
  runAuthorizationCodeServiceContractTests: "subclass `udibo.oauth2.testing.contract.AuthorizationCodeServiceContract` as a pytest class",
  runAuthRequestStorageContractTests: "subclass `udibo.oauth2.testing.contract.AuthRequestStorageContract` as a pytest class",
  runClientServiceContractTests: "subclass `udibo.oauth2.testing.contract.ClientServiceContract` as a pytest class",
  runCodeExchangeContractTests: "subclass `udibo.oauth2.testing.contract.CodeExchangeContract` as a pytest class",
  runDeviceAuthorizationServiceContractTests: "subclass `udibo.oauth2.testing.contract.DeviceAuthorizationServiceContract` as a pytest class",
  runDeviceCodeExchangeContractTests: "subclass `udibo.oauth2.testing.contract.DeviceCodeExchangeContract` as a pytest class",
  runDiscoveryCacheContractTests: "subclass `udibo.oauth2.testing.contract.DiscoveryCacheContract` as a pytest class",
  runDpopReplayStoreContractTests: "subclass `udibo.oauth2.testing.contract.DpopReplayStoreContract` as a pytest class",
  runDpopTokenStorageContractTests: "subclass `udibo.oauth2.testing.contract.DpopTokenStorageContract` as a pytest class",
  runLockoutStoreContractTests: "subclass `udibo.oauth2.testing.contract.LockoutStoreContract` as a pytest class",
  runMfaStoreContractTests: "subclass `udibo.oauth2.testing.contract.MfaStoreContract` as a pytest class",
  runOtpStoreContractTests: "subclass `udibo.oauth2.testing.contract.OtpStoreContract` as a pytest class",
  runPasskeyChallengeStoreContractTests: "subclass `udibo.oauth2.testing.contract.PasskeyChallengeStoreContract` as a pytest class",
  runPasskeyStoreContractTests: "subclass `udibo.oauth2.testing.contract.PasskeyStoreContract` as a pytest class",
  runRateLimitStoreContractTests: "subclass `udibo.oauth2.testing.contract.RateLimitStoreContract` as a pytest class",
  runTokenExchangeContractTests: "subclass `udibo.oauth2.testing.contract.TokenExchangeContract` as a pytest class",
  runTokenFlowStoreContractTests: "subclass `udibo.oauth2.testing.contract.TokenFlowStoreContract` as a pytest class",
  runTokenGeneratorContractTests: "subclass `udibo.oauth2.testing.contract.TokenGeneratorContract` as a pytest class",
  runTokenPolicyContractTests: "subclass `udibo.oauth2.testing.contract.TokenPolicyContract` as a pytest class",
  runTokenReaderContractTests: "subclass `udibo.oauth2.testing.contract.TokenReaderContract` as a pytest class",
  runTokenRotationContractTests: "subclass `udibo.oauth2.testing.contract.TokenRotationContract` as a pytest class",
  runTokenStoreContractTests: "subclass `udibo.oauth2.testing.contract.TokenStoreContract` as a pytest class",
  runUserServiceContractTests: "subclass `udibo.oauth2.testing.contract.UserServiceContract` as a pytest class",
  safeReturnTo: "`udibo.oauth2.url.safe_return_to`",
  SafeReturnToOptions: "keyword arguments of `udibo.oauth2.url.safe_return_to`",
  Scope: "`udibo.oauth2.Scope`",
  ScopeDecision: "`udibo.oauth2.server.ScopeDecision`",
  ScopeSyntaxError: "`udibo.oauth2.ScopeSyntaxError`",
  seal: "`udibo.oauth2.crypto.seal`",
  sealJson: "`udibo.oauth2.crypto.seal_json`",
  Secret: "`udibo.oauth2.Secret`",
  SECRET_PLACEHOLDER: "`udibo.oauth2.SECRET_PLACEHOLDER`",
  ServerError: "`udibo.oauth2.ServerError`",
  SessionState: "`udibo.oauth2.client.SessionState`",
  sha256Hash: "`udibo.oauth2.crypto.sha256_hash`",
  SIGNED_OUT: "`udibo.oauth2.client.SIGNED_OUT`",
  SlowDownError: "`udibo.oauth2.SlowDownError`",
  StoredAuthRequestRecord: "`udibo.oauth2.client.StoredAuthRequestRecord`",
  storedAuthRequestRecord: "`udibo.oauth2.client.stored_auth_request_record`",
  StoredTokenBundle: "`udibo.oauth2.client.StoredTokenBundle`",
  storedTokenBundle: "`udibo.oauth2.client.stored_token_bundle`",
  systemClock: "`udibo.oauth2.SYSTEM_CLOCK`",
  TemporarilyUnavailableError: "`udibo.oauth2.TemporarilyUnavailableError`",
  timingSafeEqualString: "`udibo.oauth2.crypto.timing_safe_equal_string`",
  Token: "`udibo.oauth2.Token`",
  TokenBundle: "`udibo.oauth2.client.TokenBundle`",
  TokenConfirmation: "`udibo.oauth2.TokenConfirmation`",
  TokenExchangeContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.TokenExchangeContract`",
  TokenFlowRecord: "`udibo.oauth2.identity.TokenFlowRecord`",
  TokenFlowStore: "`udibo.oauth2.identity.TokenFlowStore`",
  TokenFlowStoreContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.TokenFlowStoreContract`",
  TokenGenerator: "`udibo.oauth2.server.TokenGenerator`",
  TokenGeneratorContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.TokenGeneratorContract`",
  TokenPolicy: "`udibo.oauth2.server.TokenPolicy`",
  TokenPolicyContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.TokenPolicyContract`",
  TokenPurpose: "`udibo.oauth2.identity.TokenPurpose`",
  TokenReader: "`udibo.oauth2.server.TokenReader`",
  TokenReaderContractFixture: "`udibo.oauth2.testing.contract.TokenReaderFixture`",
  TokenReaderContractOptions: "methods of `udibo.oauth2.testing.contract.TokenReaderContract`",
  TokenRefreshedEvent: "`udibo.oauth2.client.TokenRefreshedEvent`",
  TokenResponse: "`udibo.oauth2.TokenResponse`",
  TokenRotationBarriers: "`udibo.oauth2.testing.contract.TokenRotationBarriers`",
  TokenRotationContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.TokenRotationContract`",
  TokenRotationContractServices: "`udibo.oauth2.testing.contract.TokenRotationServices`",
  TokenStorage: "`udibo.oauth2.client.TokenStorage`",
  TokenStore: "`udibo.oauth2.server.TokenStore`",
  TokenStoreContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.TokenStoreContract`",
  TokenTypeHint: "`udibo.oauth2.server.TokenTypeHint`",
  toOAuth2Error: "`udibo.oauth2.to_oauth2_error`",
  tryParseBasicAuth: "`udibo.oauth2.try_parse_basic_auth`",
  UnauthorizedClientError: "`udibo.oauth2.UnauthorizedClientError`",
  unseal: "`udibo.oauth2.crypto.unseal`",
  unsealJson: "`udibo.oauth2.crypto.unseal_json`",
  UnsupportedGrantTypeError: "`udibo.oauth2.UnsupportedGrantTypeError`",
  UnsupportedResponseTypeError: "`udibo.oauth2.UnsupportedResponseTypeError`",
  UnsupportedTokenTypeError: "`udibo.oauth2.UnsupportedTokenTypeError`",
  UseDpopNonceError: "`udibo.oauth2.UseDpopNonceError`",
  User: "`udibo.oauth2.User`",
  UserInfoClaims: "`udibo.oauth2.client.UserInfoClaims`",
  UserService: "`udibo.oauth2.server.UserService`",
  UserServiceContractOptions: "methods and class variables of `udibo.oauth2.testing.contract.UserServiceContract`",
  validateCodeChallenge: "`udibo.oauth2.pkce.validate_code_challenge`",
  validateCodeVerifier: "`udibo.oauth2.pkce.validate_code_verifier`",
  verifyCodeChallenge: "`udibo.oauth2.pkce.verify_code_challenge`",
  verifyDpopProof: "udibo.oauth2.server.verify_dpop_proof",
  VerifyIssuerOptions: "keyword arguments of `udibo.oauth2.client.DirectClient.verify_authorization_response_issuer`",
};

// Exports Python does not port, with the reason.
const notPorted: Record<string, string> = {
  ResourceServerConstructor: "A Python class is its own constructor: ResourceServer[ClientT, UserT](...).",
  OAuth2ErrorClass: "Python names an error class as type[OAuth2Error].",
  OAuth2Types:
    "Python parameterizes generics directly (AuthorizationServer[ClientT, UserT]); udibo.oauth2.ClientT and UserT are the type variables.",
  OAuth2ProblemDetailsExtensions: "OAuth2Error.to_dict returns a plain dict; the extension members are documented on OAuth2Error.",
  SecretInput: "A parameter that takes a secret accepts a str or a Secret; no alias is needed.",
  toArrayBuffer: "Python uses bytes throughout.",
  BaseOptions: "A Python client takes an HttpTransport (`transport=`) in place of a fetch function.",
};

function issue(n: number): string {
  return `[#${n}](https://github.com/udibo/oauth2/issues/${n})`;
}

function disposition({ name, file, specifier }: PublicSymbol): [string, string] {
  if (specifier.includes("/react")) return ["Browser UI", "TypeScript"];
  if (Object.hasOwn(implemented, name)) return [implemented[name]!, "Available"];
  if (Object.hasOwn(notPorted, name)) return [notPorted[name]!, "Not ported"];
  if (/^(IndexedDB|SessionStorage|LocalStorage|Browser)/.test(name) && file.startsWith("client/")) {
    return ["Browser API", "TypeScript"];
  }
  if (specifier.includes("/hono/bff")) return ["Planned", issue(705)];
  if (specifier.includes("/express/") || specifier.includes("/hono/")) return ["Planned: ASGI, FastAPI, Django and Flask adapters", issue(706)];
  if (specifier.includes("/testing/contract")) return ["Planned", issue(696)];
  if (specifier.includes("/identity/passkeys")) return ["Planned", issue(704)];
  if (/identity\/(external|providers)/.test(file)) return ["Planned", issue(704)];
  if (specifier.includes("/identity")) return ["Planned", issue(703)];
  if (/^Bff/.test(name) && file.startsWith("client/")) return ["Planned", issue(705)];
  if (specifier.includes("/client")) return ["Planned", issue(699)];
  if (specifier.includes("/server/resource") || /jwks-token-reader|introspection-token-reader|resource-server/.test(file)) {
    return ["Planned", issue(698)];
  }
  if (file.includes("/grants/")) return ["Planned", issue(701)];
  if (/oidc|signing|userinfo|id-token/i.test(file)) return ["Planned", issue(702)];
  if (file.startsWith("server/services/")) return ["Planned", issue(696)];
  if (file === "models/authorization.ts") return ["Planned", issue(698)];
  if (file.startsWith("models/")) return ["Planned", issue(696)];
  if (file.startsWith("server/")) return ["Planned", issue(700)];
  if (specifier.includes("/testing")) return ["Planned", issue(708)];
  if (/crypto|jwt|jws|jwk|seal|pbkdf2|totp/i.test(file)) return ["Planned", issue(695)];
  return ["Planned", issue(694)];
}

const root = fileURLToPath(new URL("../../typescript/", import.meta.url));
const symbols = publicSymbols(root);
const names = new Set(symbols.map((s) => s.name));
for (const name of [...Object.keys(implemented), ...Object.keys(notPorted)]) {
  if (!names.has(name)) throw new Error(`Python mapping refers to an unknown TypeScript export: ${name}`);
}
const rows = symbols.map((symbol) => ({ symbol, disposition: disposition(symbol) }));
const count = (status: string): number => rows.filter((row) => row.disposition[1] === status).length;
const lines = [
  "# TypeScript to Python export map", "",
  `This inventory covers ${symbols.length} public TypeScript exports, grouped by import path: ` +
    `${count("Available")} available in Python, ${count("Not ported")} not ported with a reason, ` +
    `${count("TypeScript")} browser-only, and the rest planned in the issue named. ` +
    "Python names are fully qualified; `from udibo import oauth2` is the usual import.", "",
  "Regenerate from the repository with `node python/scripts/export-map.ts`. CI checks this file against the " +
    "published TypeScript entrypoints, and `tests/test_exports.py` imports every Python name an Available row gives.", "",
];
for (const entry of new Set(symbols.map((s) => s.specifier))) {
  lines.push(`## \`${entry}\``, "", "| TypeScript export | Python API | Status |", "| --- | --- | --- |");
  for (const { symbol, disposition: [target, status] } of rows.filter((row) => row.symbol.specifier === entry)) {
    lines.push(`| \`${symbol.name}\` | ${target} | ${status} |`);
  }
  lines.push("");
}
const target = new URL("../EXPORTS.md", import.meta.url);
const output = lines.join("\n");
if (process.argv.includes("--check")) {
  if (readFileSync(target, "utf8") !== output) {
    process.stderr.write("Python export inventory is stale. Run node python/scripts/export-map.ts.\n");
    process.exitCode = 1;
  }
} else {
  writeFileSync(target, output);
}
