using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Testing;

/// <summary>Seed and inspect a BFF's real session store. Pass the same options used by the application.</summary>
/// <example><code>
/// static Task&lt;Secret&gt; NewCookieAsync(BffOptions options) =&gt;
///     new BffTestSessions(options).CreateAsync();
/// </code></example>
public sealed class BffTestSessions
{
    private readonly TimeProvider clock;
    private readonly ISessionStore sessions;
    private readonly string name;

    /// <summary>Use the application's clock, session storage and resolved cookie name.</summary>
    public BffTestSessions(BffOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Clock);
        ArgumentNullException.ThrowIfNull(options.Sessions);
        ArgumentNullException.ThrowIfNull(options.Cookie);
        clock = options.Clock;
        sessions = options.Sessions;
        name = options.Cookie.Resolve("oauth2_session");
    }

    private Secret Header(Secret value)
    {
        var text = name + "=" + Uri.EscapeDataString(value.Expose());
        if (value.Expose() is "" or Secret.Placeholder || text.Length > 3900) throw new InvalidOperationException("Invalid session cookie.");
        return new(text);
    }
    private Secret Parse(Secret cookie)
    {
        ArgumentNullException.ThrowIfNull(cookie);
        if (!cookie.Expose().Contains('=', StringComparison.Ordinal)) return cookie;
        using var request = new HttpRequestMessage();
        request.Headers.Add("Cookie", cookie.Expose());
        var raw = BffCookies.Read(request, name);
        return !string.IsNullOrEmpty(raw) ? new(raw) : throw new ArgumentException("Session cookie is absent.", nameof(cookie));
    }

    /// <summary>Create a session and return its Cookie request header. Default credentials last one hour and have no issuer record.</summary>
    public async Task<Secret> CreateAsync(SessionData? session = null, CancellationToken cancellationToken = default)
    {
        var now = clock.GetUtcNow();
        session ??= new(new(Pkce.GenerateVerifier(), TokenScheme.Bearer) { AccessTokenExpiresAt = now.AddHours(1) }, now);
        return Header(await sessions.CreateAsync(session, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Save a bearer token in the issuer's store and return the matching BFF Cookie header.</summary>
    public async Task<Secret> CreateAuthenticatedAsync<TClient, TUser>(ITokenStore<TClient, TUser> store, TClient client, TUser? user = null, Scope? scope = null, TimeSpan? lifetime = null, JsonObject? claims = null, CancellationToken cancellationToken = default) where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(store);
        var now = clock.GetUtcNow();
        var token = new Token<TClient, TUser>(Pkce.GenerateVerifier(), client, user) { Scope = scope, AccessTokenExpiresAt = now + (lifetime ?? TimeSpan.FromHours(1)) };
        await store.SaveAsync(token, cancellationToken).ConfigureAwait(false);
        return await CreateAsync(new(new(token.AccessToken, TokenScheme.Bearer) { Scope = scope, AccessTokenExpiresAt = token.AccessTokenExpiresAt }, now) { User = claims }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Read the current store snapshot using a Cookie header or unpadded raw session value without an equals sign.</summary>
    public Task<SessionData?> ReadAsync(Secret cookie, CancellationToken cancellationToken = default) =>
        sessions.ReadAsync(Parse(cookie), cancellationToken);

    /// <summary>Change only the BFF's access expiry and update time. Use the returned header for the next request.</summary>
    public async Task<Secret> ForceTokenExpiryAsync(Secret cookie, DateTimeOffset? expiredAt = null, CancellationToken cancellationToken = default)
    {
        var value = Parse(cookie);
        var data = await sessions.ReadAsync(value, cancellationToken).ConfigureAwait(false) ?? throw new InvalidOperationException("No such session.");
        var now = clock.GetUtcNow();
        var before = data.Tokens;
        var aged = data with { UpdatedAt = now, Tokens = new(before.AccessToken, before.TokenType) { Scope = before.Scope, IdToken = before.IdToken, AccessTokenExpiresAt = expiredAt ?? now.AddSeconds(-1) } };
        return Header(await sessions.UpdateAsync(value, aged, cancellationToken).ConfigureAwait(false));
    }
}
