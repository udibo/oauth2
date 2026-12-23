using System.Text.Json;

namespace Udibo.OAuth2;

// An ID token here still requires signature and claims verification before session mutation.
internal sealed record PendingTokens(Secret Access, TokenScheme Scheme, Secret? Refresh, Secret? Identity, Scope? Scope, DateTimeOffset? Expiry)
{
    internal Secret? Raw { get; init; }
    internal TokenBundle Bundle() => new(Access, Scheme) { IdToken = Identity, Scope = Scope, AccessTokenExpiresAt = Expiry };

    internal static PendingTokens Parse(JsonElement body, DateTimeOffset now)
    {
        if (EndpointHttp.ReportedError(body) is { } error) throw error;
        string? Field(string name)
        {
            if (!body.TryGetProperty(name, out var value)) return null;
            if (value.ValueKind != JsonValueKind.String) throw EndpointHttp.Invalid("Expected a token response string.");
            return value.GetString();
        }
        Secret? Credential(string name) => Field(name) switch
        {
            null => null,
            "" or Secret.Placeholder => throw EndpointHttp.Invalid("Invalid credential in token response."),
            var text => new Secret(text)
        };
        var access = Credential("access_token") ?? throw EndpointHttp.Invalid("Missing access token.");
        var scheme = Field("token_type")?.ToUpperInvariant() switch
        {
            null or "BEARER" => TokenScheme.Bearer,
            "DPOP" => TokenScheme.DPoP,
            _ => throw EndpointHttp.Invalid("Unsupported token type.")
        };
        DateTimeOffset? expiry = null;
        if (body.TryGetProperty("expires_in", out var duration))
        {
            if (duration.ValueKind != JsonValueKind.Number || !duration.TryGetDouble(out var seconds) || seconds < 0 ||
                Math.Truncate(seconds) != seconds || seconds > (DateTimeOffset.MaxValue - now).Ticks / TimeSpan.TicksPerSecond)
                throw EndpointHttp.Invalid("Invalid token lifetime.");
            expiry = now.ToUniversalTime().AddSeconds((long)seconds);
        }
        Scope? scope;
        try { scope = Field("scope") is { } text ? Scope.Parse(text) : null; }
        catch (FormatException) { throw EndpointHttp.Invalid("Invalid token scope."); }
        return new(access, scheme, Credential("refresh_token"), Credential("id_token"), scope, expiry) { Raw = new Secret(body.GetRawText()) };
    }
}

internal sealed class TokenEndpointClient
{
    private readonly EndpointHttp http;
    private readonly TimeProvider clock;
    private readonly Uri endpoint;
    private readonly string id;
    private readonly Secret? password;
    private readonly DpopKey? key;
    private readonly bool basic;
    private volatile string? nonce;

    internal TokenEndpointClient(EndpointHttp http, TimeProvider clock, Uri endpoint, string id, Secret? password, ClientAuthenticationMethod method, DpopKey? key)
    {
        ArgumentException.ThrowIfNullOrEmpty(id);
        if (!method.IsKnown || (method == ClientAuthenticationMethod.None) != (password is null) || password?.Expose().Length == 0)
            throw new ArgumentException("Client authentication method and credentials disagree.", nameof(method));
        this.http = http;
        this.clock = clock;
        this.endpoint = endpoint;
        this.id = id;
        this.password = password;
        this.key = key;
        basic = method == ClientAuthenticationMethod.ClientSecretBasic;
    }

    internal async Task<PendingTokens> ExchangeAsync(Dictionary<string, string> grant, CancellationToken cancellationToken)
    {
        var json = await PostAsync(grant, false, cancellationToken).ConfigureAwait(false);
        var result = PendingTokens.Parse(json, clock.GetUtcNow());
        if (result.Scheme == TokenScheme.DPoP && key == null) throw EndpointHttp.Invalid("A DPoP token requires a proof key.");
        return result;
    }

    internal async Task<JsonElement> PostAsync(Dictionary<string, string> grant, bool discardSuccess, CancellationToken cancellationToken, bool resource = false, int maxBytes = 65536)
    {
        var fields = new Dictionary<string, string>(grant, StringComparer.Ordinal);
        fields.Remove("client_id");
        fields.Remove("client_secret");
        if (!basic)
        {
            fields.Add("client_id", id);
            if (password is not null) fields.Add("client_secret", password.Expose());
        }
        var requestNonce = nonce;
        HttpRequestMessage Create(Uri uri)
        {
            var proof = key?.CreateProof(new(HttpMethod.Post, uri), requestNonce);
            var message = new HttpRequestMessage(HttpMethod.Post, uri) { Content = new FormUrlEncodedContent(fields) };
            message.Headers.Accept.ParseAdd("application/json");
            if (basic) message.Headers.Authorization = System.Net.Http.Headers.AuthenticationHeaderValue.Parse(new BasicAuth(id, password!).Encode().Expose());
            if (proof is not null) message.Headers.Add("DPoP", proof.Expose());
            return message;
        }
        void Observe(HttpResponseMessage response)
        {
            if (key != null && response.Headers.TryGetValues("DPoP-Nonce", out var values) && values.ToArray() is [var value] &&
                value.Length is > 0 and <= 4096 && value.All(c => c is >= '!' and <= '~' and not '"' and not '\\')) requestNonce = nonce = value;
        }
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                var json = await http.JsonAsync(Create, endpoint, false, maxBytes, cancellationToken, resource ? EndpointHttp.CheckResourceStatus : Observe, discardSuccess).ConfigureAwait(false);
                if (json.ValueKind == JsonValueKind.Object && EndpointHttp.ReportedError(json) is { } error) throw error;
                return json;
            }
            catch (UpstreamOAuth2Exception e) when (attempt == 0 && key != null && e.Code == ErrorCode.UseDPoPNonce) { }
        }
    }
}
