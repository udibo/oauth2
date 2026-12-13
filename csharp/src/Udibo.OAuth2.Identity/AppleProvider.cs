using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Identity;

/// <summary>Signing configuration for an Apple Services ID.</summary>
/// <example><code>
/// static Task&lt;Secret&gt; ForAppleAsync(AppleClientSecretOptions options) =&gt;
///     new AppleClientSecretFactory(options).GetAsync();
/// </code></example>
public sealed record AppleClientSecretOptions
{
    /// <summary>Apple authorization server audience for signed client secrets.</summary>
    public const string Audience = "https://appleid.apple.com";
    /// <summary>Maximum lifetime Apple permits for a signed client secret.</summary>
    public const int MaxLifetimeSeconds = 15777000;

    /// <summary>Team identifier from the developer account.</summary>
    public required string TeamId { get; init; }
    /// <summary>Identifier of the signing key.</summary>
    public required string KeyId { get; init; }
    /// <summary>Services ID.</summary>
    public required string ClientId { get; init; }
    /// <summary>P-256 signing key in unencrypted PKCS#8 PEM format.</summary>
    public required Secret PrivateKey { get; init; }
    /// <summary>Lifetime of a new assertion in seconds.</summary>
    public int LifetimeSeconds { get; init; } = 15552000;
    /// <summary>Renew a cached assertion this many seconds before expiry.</summary>
    public int RenewBeforeSeconds { get; init; } = 3600;
    /// <summary>Clock for issuing and renewing assertions.</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;
}

/// <summary>Signs and caches ES256 client assertions for one Apple Services ID.</summary>
/// <example><code>
/// static Task&lt;Secret&gt; ForAppleAsync(AppleClientSecretOptions options) =&gt;
///     new AppleClientSecretFactory(options).GetAsync();
/// </code></example>
public sealed class AppleClientSecretFactory
{
    private readonly AppleClientSecretOptions options;
    private readonly Lock gate = new();
    private Secret? cached;
    private long issued;
    /// <summary>Create a lazy signer. Key import failures are never cached.</summary>
    public AppleClientSecretFactory(AppleClientSecretOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Clock);
        if (string.IsNullOrWhiteSpace(options.TeamId) || string.IsNullOrWhiteSpace(options.KeyId) || string.IsNullOrWhiteSpace(options.ClientId) || options.PrivateKey is null || options.LifetimeSeconds is <= 0 or > AppleClientSecretOptions.MaxLifetimeSeconds || options.RenewBeforeSeconds < 0) throw Configuration();
        this.options = options with { TeamId = options.TeamId.Trim(), KeyId = options.KeyId.Trim(), ClientId = options.ClientId.Trim() };
    }
    private static ExternalAuthException Configuration() => new("apple", ExternalAuthErrorCode.Configuration);
    /// <summary>Return a live assertion, renewing on first use or when its renewal window begins.</summary>
    public Task<Secret> GetAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var now = options.Clock.GetUtcNow().ToUnixTimeSeconds();
            if (cached is null || now < issued || now >= issued + options.LifetimeSeconds - options.RenewBeforeSeconds)
            {
                cached = Sign(now);
                issued = now;
            }
            return Task.FromResult(cached);
        }
    }
    /// <summary>Generate a fresh assertion without using the cache.</summary>
    public Task<Secret> GenerateAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(Sign(options.Clock.GetUtcNow().ToUnixTimeSeconds()));
    }
    private Secret Sign(long now)
    {
        var pem = options.PrivateKey.Expose().AsSpan().Trim();
        if (!PemEncoding.TryFind(pem, out var fields) || !pem[fields.Label].SequenceEqual("PRIVATE KEY") || pem[fields.Location].Length != pem.Length) throw Configuration();
        var bytes = Convert.FromBase64String(pem[fields.Base64Data].ToString());
        try
        {
            using var ec = ECDsa.Create();
            ec.ImportPkcs8PrivateKey(bytes, out var consumed);
            if (consumed != bytes.Length || ec.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value) throw Configuration();
            using var signer = JwsKey.OwnP256(ec);
            var header = new JsonObject { ["alg"] = "ES256", ["kid"] = options.KeyId };
            var payload = new JsonObject { ["iss"] = options.TeamId, ["sub"] = options.ClientId, ["aud"] = AppleClientSecretOptions.Audience, ["iat"] = now, ["exp"] = now + options.LifetimeSeconds };
            return signer.Sign(JsonElement.Parse(header.ToJsonString()), JsonElement.Parse(payload.ToJsonString()));
        }
        catch (CryptographicException) { throw Configuration(); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
}

/// <summary>Apple registration and client assertion callback. Supply an AppleClientSecretFactory or your own key service.</summary>
/// <example><code>
/// static IExternalProvider ForApple(AppleProviderOptions options) =&gt; ExternalProviders.Apple(options);
/// </code></example>
public sealed record AppleProviderOptions
{
    /// <summary>Services ID.</summary>
    public required string ClientId { get; init; }
    /// <summary>Return the current client assertion for this Services ID.</summary>
    public required Func<CancellationToken, Task<Secret>> ClientSecretAsync { get; init; }
    /// <summary>Apple permissions. A nonempty request uses form_post.</summary>
    public Scope Scopes { get; init; } = Scope.Parse("name email");
    /// <summary>Verification clock.</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    /// <summary>Allowed difference in seconds between issuer and application clocks.</summary>
    public int ClockToleranceSeconds { get; init; } = ProtocolDefaults.IdTokenClockTolerance;
    /// <summary>Optional dedicated client with automatic redirects disabled.</summary>
    public HttpClient? HttpClient { get; init; }
}

public static partial class ExternalProviders
{
    /// <summary>Sign in with Apple. Require a signed RS256 ID token with a key identifier and matching nonce.</summary>
    public static IExternalProvider Apple(AppleProviderOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.ClientId);
        ArgumentNullException.ThrowIfNull(options.ClientSecretAsync);
        ArgumentNullException.ThrowIfNull(options.Scopes);
        ArgumentNullException.ThrowIfNull(options.Clock);
        ArgumentOutOfRangeException.ThrowIfNegative(options.ClockToleranceSeconds);
        return new AppleConnector(options with { ClientId = options.ClientId.Trim() });
    }
    private sealed class AppleConnector(AppleProviderOptions options) : IExternalProvider
    {
        private const string Issuer = AppleClientSecretOptions.Audience;
        private static readonly Uri Authorize = new(Issuer + "/auth/authorize"), Token = new(Issuer + "/auth/token"), Jwks = new(Issuer + "/auth/keys");
        private readonly ProviderKeys keys = new("apple", options.ClientId, new(options.HttpClient ?? ProviderHttp.PublicClient, options.Clock, null), options.Clock, options.ClockToleranceSeconds, AzpPolicy.Conditional, true);
        public string Id => "apple";
        public string DisplayName => "Apple";
        public bool UsesPkce => false;
        public bool UsesNonce => true;
        public Scope DefaultScopes => options.Scopes;
        public Task<Secret> BuildAuthorizationUrlAsync(ExternalAuthTransient transient, Scope scopes, string? prompt = null, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(scopes);
            ExternalAuthFlow.Validate(this, transient);
            return ProviderHttp.AuthorizeAsync(Authorize, options.ClientId, transient, scopes.ToString(), null, scopes.Tokens.Count > 0 ? [new("response_mode", "form_post")] : [], cancellationToken);
        }
        public async Task<ExternalProfile> FetchProfileAsync(ExternalAuthTransient transient, Secret code, string? issuer = null, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(code);
            ExternalAuthFlow.Validate(this, transient);
            if (code.Expose().Length == 0) throw new ExternalAuthException(Id, ExternalAuthErrorCode.InvalidCallback);
            ProviderHttp.CheckIssuer(Id, Issuer, issuer, false);
            var assertion = await options.ClientSecretAsync(cancellationToken).ConfigureAwait(false);
            if (string.IsNullOrEmpty(assertion?.Expose())) throw new ExternalAuthException(Id, ExternalAuthErrorCode.Configuration);
            var result = await ProviderHttp.TokenAsync(options.HttpClient ?? ProviderHttp.PublicClient, options.Clock, Id, Token, new(StringComparer.Ordinal)
            {
                ["grant_type"] = "authorization_code",
                ["code"] = code.Expose(),
                ["redirect_uri"] = transient.RedirectUri,
                ["client_id"] = options.ClientId,
                ["client_secret"] = assertion.Expose()
            }, cancellationToken).ConfigureAwait(false);
            var claims = await keys.VerifyAsync(ProviderHttp.Credential(Id, result["id_token"]), Jwks, Issuer, transient.Nonce!, cancellationToken).ConfigureAwait(false);
            return new() { Provider = Id, Subject = ProviderHttp.Text(claims["sub"])!, Email = ProviderHttp.Text(claims["email"]), EmailVerified = ProviderHttp.Flag(claims["email_verified"]) || ProviderHttp.Text(claims["email_verified"]) == "true", Raw = claims };
        }
    }
}
