using System.Text.Json.Nodes;
namespace Udibo.OAuth2.Identity;
#pragma warning disable CA1054,CA1056 // Preserve exact redirect spelling, including explicit loopback ports.
#pragma warning disable CA1032 // A provider and a machine-readable code are mandatory.

/// <summary>Failure categories for sign-in with an external provider.</summary>
/// <example><code>
/// static bool InvalidState(ExternalAuthException error) =&gt; error.Code == ExternalAuthErrorCode.StateMismatch;
/// </code></example>
public enum ExternalAuthErrorCode
{
    /// <summary>Invalid provider or callback configuration.</summary>
    Configuration,
    /// <summary>The provider refused or could not complete sign-in.</summary>
    ProviderError,
    /// <summary>Missing, repeated or inconsistent callback parameters.</summary>
    InvalidCallback,
    /// <summary>Callback state does not match the stored transaction.</summary>
    StateMismatch,
    /// <summary>Transaction timestamp is outside its lifetime.</summary>
    TransientExpired,
    /// <summary>Identity token is not bound to the expected nonce.</summary>
    NonceMismatch
}
/// <summary>Sign-in failure with a fixed diagnostic that cannot echo upstream credentials.</summary>
/// <example><code>
/// static bool InvalidState(ExternalAuthException error) =&gt; error.Code == ExternalAuthErrorCode.StateMismatch;
/// </code></example>
public sealed class ExternalAuthException : Exception
{
    /// <summary>Report a categorized provider failure.</summary>
    public ExternalAuthException(string provider, ExternalAuthErrorCode code) : base(code switch
    {
        ExternalAuthErrorCode.Configuration => "Invalid external sign-in configuration.",
        ExternalAuthErrorCode.ProviderError => "The external provider could not complete sign-in.",
        ExternalAuthErrorCode.InvalidCallback => "Invalid authorization callback.",
        ExternalAuthErrorCode.StateMismatch => "Sign-in state mismatch.",
        ExternalAuthErrorCode.TransientExpired => "Sign-in transaction expired.",
        ExternalAuthErrorCode.NonceMismatch => "Identity token nonce mismatch.",
        _ => throw new ArgumentOutOfRangeException(nameof(code))
    }) => (Provider, Code) = (provider, code);
    /// <summary>Configured provider identifier.</summary>
    public string Provider { get; }
    /// <summary>Machine-readable failure.</summary>
    public ExternalAuthErrorCode Code { get; }
}
/// <summary>Account attributes from one provider. Identify the account using the provider and subject together.</summary>
/// <example><code>
/// static bool HasVerifiedEmail(ExternalProfile value) =&gt; value.EmailVerified == true &amp;&amp; !string.IsNullOrEmpty(value.Email);
/// </code></example>
public sealed record ExternalProfile
{
    /// <summary>Configured provider identifier.</summary>
    public required string Provider { get; init; }
    /// <summary>Stable account identifier at the provider.</summary>
    public required string Subject { get; init; }
    /// <summary>Provider-supplied address.</summary>
    public string? Email { get; init; }
    /// <summary>Whether the same source verified this address.</summary>
    public bool EmailVerified { get; init; }
    /// <summary>Display name.</summary>
    public string? Name { get; init; }
    /// <summary>Given name.</summary>
    public string? GivenName { get; init; }
    /// <summary>Family name.</summary>
    public string? FamilyName { get; init; }
    /// <summary>Profile image location.</summary>
    public string? Picture { get; init; }
    /// <summary>Provider-specific profile fields. Treat these as private and untrusted.</summary>
    public JsonObject Raw { get; init; } = new();
    /// <inheritdoc/>
    public override string ToString() => nameof(ExternalProfile);
}
/// <summary>Short-lived request state. Bind it to the initiating browser session and take it once.</summary>
/// <example><code>
/// static ExternalAuthTransient Resume(StoredExternalAuthTransient stored) =&gt; stored.Restore();
/// </code></example>
public sealed record ExternalAuthTransient
{
    /// <summary>Provider routing key.</summary>
    public required string Provider { get; init; }
    /// <summary>CSRF binding.</summary>
    public required Secret State { get; init; }
    /// <summary>Original callback address, as registered.</summary>
    public required string RedirectUri { get; init; }
    /// <summary>Issue time.</summary>
    public required DateTimeOffset CreatedAt { get; init; }
    /// <summary>PKCE verifier.</summary>
    public Secret? CodeVerifier { get; init; }
    /// <summary>OIDC nonce.</summary>
    public Secret? Nonce { get; init; }
    /// <summary>Prepare for protected storage.</summary>
    public StoredExternalAuthTransient ToStored() => new(this);
}
/// <summary>Explicit persistence adapter. Protect the serialized data from disclosure and modification.</summary>
/// <example><code>
/// static ExternalAuthTransient Resume(StoredExternalAuthTransient stored) =&gt; stored.Restore();
/// </code></example>
public sealed class StoredExternalAuthTransient
{
    private readonly ExternalAuthTransient value;
    internal StoredExternalAuthTransient(ExternalAuthTransient value) => this.value = value;
    /// <summary>Produce a sensitive storage document.</summary>
    public JsonObject ToJson()
    {
        var result = new JsonObject { ["provider"] = value.Provider, ["state"] = value.State.Expose(), ["redirectUri"] = value.RedirectUri, ["createdAt"] = value.CreatedAt.ToUnixTimeMilliseconds() };
        if (value.CodeVerifier is { } verifier) result["codeVerifier"] = verifier.Expose();
        if (value.Nonce is { } nonce) result["nonce"] = nonce.Expose();
        return result;
    }
    /// <summary>Read a trusted storage document.</summary>
    public static StoredExternalAuthTransient FromJson(JsonObject document)
    {
        ArgumentNullException.ThrowIfNull(document);
        string Read(string key) => document[key]?.GetValue<string>() ?? throw new FormatException();
        return new(new() { Provider = Read("provider"), State = new(Read("state")), RedirectUri = Read("redirectUri"), CreatedAt = DateTimeOffset.FromUnixTimeMilliseconds(document["createdAt"]?.GetValue<long>() ?? throw new FormatException()), CodeVerifier = document.ContainsKey("codeVerifier") ? new(Read("codeVerifier")) : null, Nonce = document.ContainsKey("nonce") ? new(Read("nonce")) : null });
    }
    /// <summary>Return the typed sign-in transaction.</summary>
    public ExternalAuthTransient Restore() => value;
}
/// <summary>Redirect and state to retain for a single sign-in attempt.</summary>
/// <param name="Url">Provider authorization URL including sensitive state.</param>
/// <param name="Transient">Transaction to persist before redirecting.</param>
/// <example><code>
/// static Task&lt;ExternalAuthStartResult&gt; BeginAsync(IExternalProvider provider) =&gt;
///     new ExternalAuthFlow(provider).StartAsync("https://app.example/callback");
/// </code></example>
public sealed record ExternalAuthStartResult(Secret Url, ExternalAuthTransient Transient);

/// <summary>Authorization endpoint and profile exchange for a single external identity provider.</summary>
/// <example><code>
/// static Task&lt;ExternalAuthStartResult&gt; BeginAsync(IExternalProvider provider) =&gt;
///     new ExternalAuthFlow(provider).StartAsync("https://app.example/callback");
/// </code></example>
public interface IExternalProvider
{
    /// <summary>Stable routing key.</summary>
    string Id { get; }
    /// <summary>Label for application UI.</summary>
    string DisplayName { get; }
    /// <summary>Permissions requested by default.</summary>
    Scope DefaultScopes { get; }
    /// <summary>Whether a verifier must be generated.</summary>
    bool UsesPkce { get; }
    /// <summary>Whether identity tokens require a nonce.</summary>
    bool UsesNonce { get; }
    /// <summary>Build the redirect without exposing the verifier.</summary>
    Task<Secret> BuildAuthorizationUrlAsync(ExternalAuthTransient transient, Scope scopes, string? prompt = null, CancellationToken cancellationToken = default);
    /// <summary>Verify issuer binding, exchange a code and authenticate the profile.</summary>
    Task<ExternalProfile> FetchProfileAsync(ExternalAuthTransient transient, Secret code, string? issuer = null, CancellationToken cancellationToken = default);
}
/// <summary>Start and finish sign-in with an external provider using browser-bound request state.</summary>
/// <example><code>
/// static Task&lt;ExternalAuthStartResult&gt; BeginAsync(IExternalProvider provider) =&gt;
///     new ExternalAuthFlow(provider).StartAsync("https://app.example/callback");
/// </code></example>
public sealed class ExternalAuthFlow
{
    private readonly TimeProvider clock;
    private readonly TimeSpan lifetime;
    /// <summary>Bind this flow to one provider. Transactions expire after ten minutes by default.</summary>
    public ExternalAuthFlow(IExternalProvider provider, TimeProvider? clock = null, TimeSpan? maxTransientAge = null)
    {
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentException.ThrowIfNullOrEmpty(provider.Id);
        Provider = provider;
        this.clock = clock ?? TimeProvider.System;
        lifetime = maxTransientAge ?? TimeSpan.FromMinutes(10);
        if (lifetime <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(maxTransientAge));
    }
    /// <summary>Provider that owns these transactions.</summary>
    public IExternalProvider Provider { get; }
    private static bool IsLocalhostSubdomain(string host) =>
        host.EndsWith(".localhost", StringComparison.Ordinal) &&
        host[..^".localhost".Length].Split('.').All(label => label.Length > 0 && label[0] != '-' && label[^1] != '-' && label.All(c => c is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-'));
    internal static Uri Endpoint(string id, string value, bool callback = false)
    {
        if (Uri.TryCreate(value, UriKind.Absolute, out var url) && url.Host.Length != 0 && url.UserInfo.Length == 0 && !value.Contains('#', StringComparison.Ordinal) && !value.Contains('\\', StringComparison.Ordinal) && !value.Any(char.IsControl))
        {
            if (url.Scheme == "https") return url;
            if (url.Scheme == "http" && value.StartsWith("http://", StringComparison.OrdinalIgnoreCase) && (url.Host is "localhost" or "127.0.0.1" or "[::1]" || callback && IsLocalhostSubdomain(url.Host)))
            {
                var authority = value.AsSpan(7);
                if (authority.StartsWith(url.Host, StringComparison.OrdinalIgnoreCase) && (authority.Length == url.Host.Length || authority[url.Host.Length] is ':' or '/' or '?')) return url;
            }
        }
        throw new ExternalAuthException(id, ExternalAuthErrorCode.Configuration);
    }
    internal static void Validate(IExternalProvider provider, ExternalAuthTransient transient)
    {
        ArgumentNullException.ThrowIfNull(transient);
        if (string.IsNullOrEmpty(transient.State?.Expose()) || transient.Provider != provider.Id || provider.UsesPkce && (transient.CodeVerifier is not { } verifier || !Pkce.IsValidVerifier(verifier.Expose())) || provider.UsesNonce && string.IsNullOrEmpty(transient.Nonce?.Expose())) throw new ExternalAuthException(provider.Id, ExternalAuthErrorCode.Configuration);
        Endpoint(provider.Id, transient.RedirectUri, callback: true);
    }
    /// <summary>Generate independent bindings for this sign-in.</summary>
    public async Task<ExternalAuthStartResult> StartAsync(string redirectUri, Scope? scopes = null, string? prompt = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(redirectUri);
        Endpoint(Provider.Id, redirectUri, callback: true);
        var transient = new ExternalAuthTransient { Provider = Provider.Id, RedirectUri = redirectUri, State = Pkce.GenerateVerifier(), CreatedAt = default, CodeVerifier = Provider.UsesPkce ? Pkce.GenerateVerifier() : null, Nonce = Provider.UsesNonce ? Pkce.GenerateVerifier() : null };
        var url = await Provider.BuildAuthorizationUrlAsync(transient, scopes ?? Provider.DefaultScopes, prompt, cancellationToken).ConfigureAwait(false);
        return new(url, transient with { CreatedAt = DateTimeOffset.FromUnixTimeMilliseconds(clock.GetUtcNow().ToUnixTimeMilliseconds()) });
    }
    /// <summary>Validate a callback from ordered parameters. Preserve repeated names during parsing.</summary>
    public Task<ExternalProfile> FinishAsync(ExternalAuthTransient transient, IEnumerable<KeyValuePair<string, string>> parameters, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transient);
        ArgumentNullException.ThrowIfNull(parameters);
        cancellationToken.ThrowIfCancellationRequested();
        ExternalAuthException Fail(ExternalAuthErrorCode code) => new(Provider.Id, code);
        Validate(Provider, transient);
        var age = clock.GetUtcNow() - transient.CreatedAt;
        if (age < TimeSpan.Zero || age >= lifetime) throw Fail(ExternalAuthErrorCode.TransientExpired);
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (name, value) in parameters)
            if (name is "code" or "state" or "error" or "error_description" or "iss" && !fields.TryAdd(name, value)) throw Fail(ExternalAuthErrorCode.InvalidCallback);
        if (string.IsNullOrEmpty(fields.GetValueOrDefault("state"))) throw Fail(ExternalAuthErrorCode.InvalidCallback);
        if (!transient.State.MatchesPresented(fields["state"])) throw Fail(ExternalAuthErrorCode.StateMismatch);
        if (!string.IsNullOrEmpty(fields.GetValueOrDefault("error"))) throw Fail(ExternalAuthErrorCode.ProviderError);
        if (fields.GetValueOrDefault("code") is not { Length: > 0 } code || code == Secret.Placeholder) throw Fail(ExternalAuthErrorCode.InvalidCallback);
        return Provider.FetchProfileAsync(transient, new(code), fields.GetValueOrDefault("iss"), cancellationToken);
    }
}
