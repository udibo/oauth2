using System.Collections.Immutable;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Udibo.OAuth2;

/// <summary>Information for an application ending its own browser session. Check the session cookie independently.</summary>
/// <param name="Request">Incoming browser request.</param>
/// <param name="Client">Resolved registration, when available.</param>
/// <param name="Subject">Subject of a verified, possibly expired ID token hint. Never sufficient to authenticate the visitor.</param>
/// <param name="LogoutHint">Unverified application hint, if supplied.</param>
/// <example><code>
/// static bool HasClient(EndSessionContext&lt;IClient&gt; context) =&gt; context.Client is not null;
/// </code></example>
public sealed record EndSessionContext<TClient>([property: JsonIgnore] HttpRequestMessage Request, TClient? Client, string? Subject, Secret? LogoutHint) where TClient : class, IClient
{
    /// <inheritdoc/>
    public override string ToString() => nameof(EndSessionContext<TClient>);
}

/// <summary>Application result of ending a session.</summary>
/// <example><code>
/// static bool IsRefused(EndSessionResult result) =&gt; result.Refused;
/// </code></example>
public sealed class EndSessionResult
{
    /// <summary>Declines logout and suppresses response headers and client redirects.</summary>
    public bool Refused { get; init; }
    /// <summary>Trusted application destination if no client redirect is authorized. Never use user input here.</summary>
    public Uri? Fallback { get; init; }
    /// <summary>Response headers such as Set-Cookie for session cleanup. Location and Cache-Control are controlled by the endpoint.</summary>
    [JsonIgnore]
    public ImmutableArray<KeyValuePair<string, string>> Headers { get; init; } = [];
}

public sealed partial class AuthorizationServer<TClient, TUser>
{
    private (string? Subject, string[] Audiences) LogoutIdentity(AuthorizationServices<TClient, TUser> services, string? raw)
    {
        if (services.SigningKeys is not { } keys || services.Issuer == null || raw is null or "" or Secret.Placeholder) return (null, []);
        var hint = new Secret(raw);
        JsonElement header;
        try { header = IdTokenValidation.Header(hint, keys.PublicKeys.Select(k => k.GetProperty("alg").GetString()!).ToHashSet(StringComparer.Ordinal)); }
        catch (UpstreamOAuth2Exception) { return (null, []); }
        if (header.TryGetProperty("typ", out var type) && !string.Equals(type.GetString(), "JWT", StringComparison.OrdinalIgnoreCase)) return (null, []);
        var jwk = header.TryGetProperty("kid", out var kid) ? keys.PublicKeys.FirstOrDefault(k => k.GetProperty("kid").GetString() == kid.GetString()) : keys.Select().PublicJwk;
        if (!IdTokenValidation.Candidate(jwk, header)) return (null, []);
        using var verifier = JwsKey.ImportPublic(jwk);
        if (verifier.VerifyLogoutHint(hint, options.Clock) is not { } payload || !payload.TryGetProperty("iss", out var issuer) ||
            issuer.ValueKind != JsonValueKind.String || issuer.GetString() != services.Issuer.OriginalString) return (null, []);
        payload.TryGetProperty("aud", out var aud);
        var audiences = aud.ValueKind switch
        {
            JsonValueKind.String => [aud.GetString()!],
            JsonValueKind.Array => aud.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!).ToArray(),
            _ => Array.Empty<string>()
        };
        return (payload.TryGetProperty("sub", out var sub) && sub.ValueKind == JsonValueKind.String ? sub.GetString() : null, audiences);
    }

    private static Uri? LogoutDestination(TClient? client, string? requested, string? state)
    {
        if (client == null || string.IsNullOrEmpty(requested) || !client.PostLogoutRedirectUris.Contains(requested, StringComparer.Ordinal) ||
            requested.Any(c => char.IsControl(c) || c is '#' or '\\') || !Uri.TryCreate(requested, UriKind.Absolute, out var uri) ||
            uri.UserInfo.Length != 0 || uri.Scheme is "javascript" or "data" or "file") return null;
        if (string.IsNullOrEmpty(state)) return uri;
        var fields = ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(uri.Query.Split('?', 2).Last())).Where(p => p.Key != "state")
            .Append(new("state", state));
        return new Uri(requested.Split('?')[0] + "?" + string.Join('&', fields.Select(p => Uri.EscapeDataString(p.Key) + "=" + Uri.EscapeDataString(p.Value))));
    }

    /// <summary>Handles RP-initiated logout. Invalid hints do not prevent session cleanup. Only exact registered destinations receive state.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Unresolvable hints do not prevent session cleanup. Boundary propagates cancellation.")]
    public async Task<HttpResponseMessage> HandleEndSessionRequestAsync(HttpRequestMessage request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        var endpoint = ServerEndpoint.EndSession;
        if (!endpoint.Methods.Contains(request.Method.Method)) return endpoint.Refusal();
        if (options.EndSessionAsync == null) return new(HttpStatusCode.NotFound);
        try
        {
            var fields = request.Method == HttpMethod.Post ? await ReadBoundedFormAsync(request.Content, cancellationToken).ConfigureAwait(false) :
                ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(request.RequestUri!.Query.Split('?', 2).Last()));
            string? Get(string name) => fields.FirstOrDefault(p => p.Key == name).Value;
            var id = Get("client_id");
            var raw = Get("id_token_hint");
            AuthorizationServices<TClient, TUser>? services = null;
            if (!string.IsNullOrEmpty(id) || !string.IsNullOrEmpty(raw))
            {
                try { services = await ResolveServicesAsync(request, cancellationToken).ConfigureAwait(false); }
                catch (Exception failure) when (string.IsNullOrEmpty(id)) { cancellationToken.ThrowIfCancellationRequested(); options.Report(LogFailure, failure); }
            }
            var (subject, audiences) = services == null ? (null, Array.Empty<string>()) : LogoutIdentity(services, raw);
            id ??= audiences.FirstOrDefault();
            if (!string.IsNullOrEmpty(id) && audiences.Length > 0 && !audiences.Contains(id, StringComparer.Ordinal))
                throw Invalid("client_id does not match the audience of id_token_hint");
            TClient? client = null;
            if (!string.IsNullOrEmpty(id) && services != null)
            {
                try
                {
                    var found = await services.Clients.GetAsync(id, cancellationToken).ConfigureAwait(false);
                    if (found?.Id == id) client = found;
                }
                catch (Exception error) { cancellationToken.ThrowIfCancellationRequested(); options.Report(LogFailure, error); }
            }
            var hint = Get("logout_hint");
            var result = await options.EndSessionAsync(new(request, client, subject, hint is null or "" or Secret.Placeholder ? null : new(hint)), cancellationToken).ConfigureAwait(false);
            var destination = (result.Refused ? null : LogoutDestination(client, Get("post_logout_redirect_uri"), Get("state"))) ?? result.Fallback;
            var response = new HttpResponseMessage(destination == null ? HttpStatusCode.NoContent : HttpStatusCode.Found);
            if (!result.Refused) foreach (var pair in result.Headers)
                if (!pair.Key.Equals("Location", StringComparison.OrdinalIgnoreCase) && !pair.Key.Equals("Cache-Control", StringComparison.OrdinalIgnoreCase))
                    response.Headers.Add(pair.Key, pair.Value);
            response.Headers.CacheControl = new() { NoStore = true };
            response.Headers.Location = destination;
            return response;
        }
        catch (Exception error)
        {
            var mapped = OAuth2Exception.FromException(error, cancellationToken);
            if (mapped.Status >= 500) options.Report(LogFailure, error);
            return mapped.ToOAuth2Response();
        }
    }
}
