using System.Text.Json;

namespace Udibo.OAuth2;

/// <summary>Device sign-in instructions and private polling credentials.</summary>
/// <example><code>
/// static Uri Instructions(DeviceAuthorizationResponse device) =&gt; device.VerificationUri;
/// </code></example>
public sealed class DeviceAuthorizationResponse
{
    internal DeviceAuthorizationResponse(JsonElement response, DateTimeOffset now, bool insecure)
    {
        static UpstreamOAuth2Exception Invalid() => EndpointHttp.Invalid("Invalid device authorization response.");
        string Required(string field) => response.TryGetProperty(field, out var value) && value.ValueKind == JsonValueKind.String &&
            value.GetString() is { Length: > 0 } text && text != Secret.Placeholder ? text : throw Invalid();
        Uri Address(string field) => Uri.TryCreate(Required(field), UriKind.Absolute, out var uri) && EndpointHttp.Safe(uri, insecure) ? uri : throw Invalid();
        int Seconds(string field) => response.TryGetProperty(field, out var value) && value.ValueKind == JsonValueKind.Number &&
            value.TryGetInt32(out var seconds) && seconds > 0 ? seconds : throw Invalid();
        DeviceCode = new(Required("device_code"));
        UserCode = new(Required("user_code"));
        VerificationUri = Address("verification_uri");
        if (response.TryGetProperty("verification_uri_complete", out _)) VerificationUriComplete = new(Address("verification_uri_complete").OriginalString);
        ExpiresIn = TimeSpan.FromSeconds(Seconds("expires_in"));
        if (DateTimeOffset.MaxValue - now < ExpiresIn) throw Invalid();
        ExpiresAt = now.ToUniversalTime().Add(ExpiresIn);
        Interval = TimeSpan.FromSeconds(response.TryGetProperty("interval", out _) ? Seconds("interval") : ProtocolDefaults.DeviceCodeInterval);
    }
    /// <summary>Private credential presented only to the token endpoint.</summary>
    public Secret DeviceCode { get; }
    /// <summary>Code shown to the user for confirmation.</summary>
    public Secret UserCode { get; }
    /// <summary>Address at which to enter the user code.</summary>
    public Uri VerificationUri { get; }
    /// <summary>Optional complete link containing the user code, suitable for a QR code.</summary>
    public Secret? VerificationUriComplete { get; }
    /// <summary>Lifetime reported by the issuer.</summary>
    public TimeSpan ExpiresIn { get; }
    /// <summary>First expired instant, measured with the configured clock.</summary>
    public DateTimeOffset ExpiresAt { get; }
    /// <summary>Minimum pause between polls.</summary>
    public TimeSpan Interval { get; }
}

public sealed partial class DirectClient
{
    private TokenEndpointClient AuthenticatedForm(Uri endpoint) => new(transport, options.Clock, endpoint, options.ClientId, options.ClientSecret, authentication, null);

    /// <summary>Starts RFC 8628 sign-in. Show the verification address and user code to the user.</summary>
    public async Task<DeviceAuthorizationResponse> StartDeviceAuthorizationAsync(Scope? scope = null, CancellationToken cancellationToken = default)
    {
        var (endpoints, _) = await ResolveAsync(cancellationToken).ConfigureAwait(false);
        var endpoint = endpoints.DeviceAuthorization ?? throw EndpointHttp.Invalid("Missing device authorization endpoint.");
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        if ((scope ?? options.Scope) is { Tokens.Count: > 0 } requested) fields.Add("scope", requested.ToString());
        var start = options.Clock.GetUtcNow();
        var result = await AuthenticatedForm(endpoint).PostAsync(fields, false, cancellationToken).ConfigureAwait(false);
        return new(result, start, options.AllowInsecureEndpoints);
    }

    /// <summary>Polls the grant using the interval and deadline from device authorization.</summary>
    public Task<TokenBundle> PollDeviceTokenAsync(DeviceAuthorizationResponse authorization, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        return PollDeviceCodeAsync(authorization.DeviceCode, authorization.Interval, authorization.ExpiresAt, cancellationToken);
    }

    /// <summary>Polls for a device grant, honoring the issuer's interval, slow-down responses and absolute expiry.</summary>
    public async Task<TokenBundle> PollDeviceCodeAsync(Secret deviceCode, TimeSpan? interval = null, DateTimeOffset? expiresAt = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(deviceCode);
        ArgumentException.ThrowIfNullOrEmpty(deviceCode.Expose());
        var delay = interval ?? TimeSpan.FromSeconds(ProtocolDefaults.DeviceCodeInterval);
        if (delay < TimeSpan.FromSeconds(1)) delay = TimeSpan.FromSeconds(1);
        var deadline = expiresAt ?? options.Clock.GetUtcNow().AddSeconds(ProtocolDefaults.DeviceCodeLifetime);
        long order = Interlocked.Increment(ref started);
        var fields = new Dictionary<string, string>(StringComparer.Ordinal) { ["grant_type"] = GrantType.DeviceCode.ToString(), ["device_code"] = deviceCode.Expose() };
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (Expiry.IsExpired(options.Clock, deadline) || order <= Volatile.Read(ref committed)) throw InvalidSession();
            var (endpoints, metadata) = await ResolveAsync(cancellationToken).ConfigureAwait(false);
            if (Expiry.IsExpired(options.Clock, deadline) || order <= Volatile.Read(ref committed)) throw InvalidSession();
            PendingTokens result;
            try { result = await ExchangeAsync(fields, endpoints, metadata, default, null, cancellationToken).ConfigureAwait(false); }
            catch (UpstreamOAuth2Exception error) when (error.Code == ErrorCode.AuthorizationPending || error.Code == ErrorCode.SlowDown)
            {
                var remaining = deadline - options.Clock.GetUtcNow();
                if (error.Code == ErrorCode.SlowDown && delay < remaining) delay += TimeSpan.FromSeconds(5);
                if (remaining <= TimeSpan.Zero) throw InvalidSession();
                var wait = delay < remaining ? delay : remaining;
                var maximum = TimeSpan.FromMilliseconds(uint.MaxValue - 1);
                while (wait > TimeSpan.Zero)
                {
                    var chunk = wait > maximum ? maximum : wait;
                    await Task.Delay(chunk, options.Clock, cancellationToken).ConfigureAwait(false);
                    wait -= chunk;
                }
                continue;
            }
            if (Expiry.IsExpired(options.Clock, deadline)) throw InvalidSession();
            var bundle = await SaveAsync(order, result, false, cancellationToken).ConfigureAwait(false);
            Notify(new ClientEventArgs.Authenticated(bundle));
            return bundle;
        }
    }

    /// <summary>Revokes a credential with the issuer. Local session storage is unchanged.</summary>
    public async Task RevokeAsync(Secret token, TokenTypeHint? tokenTypeHint = null, CancellationToken cancellationToken = default)
    {
        var fields = TokenFields(token, tokenTypeHint);
        var (endpoints, _) = await ResolveAsync(cancellationToken).ConfigureAwait(false);
        var endpoint = endpoints.Revocation ?? throw EndpointHttp.Invalid("Missing revocation endpoint.");
        await AuthenticatedForm(endpoint).PostAsync(fields, true, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Ask the issuer about a credential under RFC 7662. Requires a confidential client.
    /// The returned claims include a boolean active member. Treat all claims as private and
    /// check activity and audience before relying on any other member.</summary>
    public async Task<JsonElement> IntrospectAsync(Secret token, TokenTypeHint? tokenTypeHint = null, CancellationToken cancellationToken = default)
    {
        if (options.ClientSecret is null) throw new InvalidOperationException("Introspection requires a confidential client.");
        var fields = TokenFields(token, tokenTypeHint);
        var (endpoints, _) = await ResolveAsync(cancellationToken).ConfigureAwait(false);
        var endpoint = endpoints.Introspection ?? throw EndpointHttp.Invalid("Missing introspection endpoint.");
        var claims = await AuthenticatedForm(endpoint).PostAsync(fields, false, cancellationToken).ConfigureAwait(false);
        if (claims.ValueKind != JsonValueKind.Object || !claims.TryGetProperty("active", out var active) ||
            active.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            throw EndpointHttp.Invalid("Missing or invalid introspection activity flag.");
        return claims;
    }

    private static Dictionary<string, string> TokenFields(Secret token, TokenTypeHint? tokenTypeHint)
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentException.ThrowIfNullOrEmpty(token.Expose());
        var fields = new Dictionary<string, string>(StringComparer.Ordinal) { ["token"] = token.Expose() };
        if (tokenTypeHint is { } hint)
        {
            if (hint == default) throw new ArgumentException("Uninitialized token hint.", nameof(tokenTypeHint));
            fields.Add("token_type_hint", hint.ToString());
        }
        return fields;
    }
}
