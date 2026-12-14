namespace Udibo.OAuth2.Testing;

/// <example><code>
/// static void Prepare(FakeTenant tenant) =&gt; tenant.SignInAs(tenant.AddUser(["posts:read"]));
/// </code></example>
public sealed partial class FakeTenant
{
    private const string CookieName = "fake_tenant_session";
    private sealed record Browser(string User, string? Organization, string? UserAgent, string? IpAddress);
    private static readonly HttpRequestOptionsKey<bool> RefuseOrganization = new("Udibo.Testing.RefuseOrganization");
    private Browser? browserIdentity;
    private readonly Dictionary<string, (Binding Binding, DateTimeOffset Expiry)> pendingCodes = new(StringComparer.Ordinal);

    /// <summary>Choose the person for subsequent requests to the authorization endpoint. Pass null to sign out.
    /// The test browser can send the returned session cookie on later requests to continue a login.</summary>
    public void SignInAs(string? userId, string? organizationId = null, string? userAgent = null, string? ipAddress = null)
    {
        var next = userId == null ? null : new Browser(userId, organizationId, userAgent, ipAddress);
        Volatile.Write(ref browserIdentity, next);
    }

    private async Task<HttpResponseMessage> AuthorizeAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var chosen = Volatile.Read(ref browserIdentity);
        var key = MemoryAuthorizationServer<App, Person>.Identity;
        var person = chosen == null ? null : people.GetValueOrDefault(chosen.User);
        request.Options.Set(key, person!);
        request.Options.Set(RefuseOrganization, false);
        if (person == null || chosen == null) return await server.Server.HandleAuthorizeRequestAsync(request, cancellationToken).ConfigureAwait(false);

        string user = person.Id;
        string? organization = chosen.Organization;
        if (request.RequestUri!.Query is { Length: > 1 } query && First(query[1..], "organization") is { Length: > 0 } requested)
        {
            organization = organizations.GetValueOrDefault(requested)?.Id ??
                organizations.Values.FirstOrDefault(org => org.Slug == requested)?.Id;
            if (organization == null) request.Options.Set(RefuseOrganization, true);
        }
        if (organization != null && Current(user, organization) == null) request.Options.Set(RefuseOrganization, true);
        var response = await server.Server.HandleAuthorizeRequestAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.Headers.Location is not { IsAbsoluteUri: true } location || location.Query.Length < 2 ||
            First(location.Query[1..], "code") is not { Length: > 0 } code) return response;
        var record = await server.Codes.GetAsync(code, CancellationToken.None).ConfigureAwait(false);
        if (record == null || record.User.Id != user) return response;
        var selected = OrganizationFor(user, organization);
        var cookies = request.Headers.TryGetValues("Cookie", out var headers) ?
            headers.SelectMany(v => v.Split(';', StringSplitOptions.TrimEntries)).Where(v => v.StartsWith(CookieName + "=", StringComparison.Ordinal)).ToArray() : [];
        var session = cookies is [var cookie] ? sessions.Values.FirstOrDefault(login =>
            login.User == user && login.Cookie.MatchesPresented(cookie[(CookieName.Length + 1)..])) : null;
        var now = clock.GetUtcNow();
        if (session == null)
        {
            session = new Login(Id(), user, now) { UserAgent = chosen.UserAgent, IpAddress = chosen.IpAddress };
            sessions.Add(session.Id, session);
            response.Headers.TryAddWithoutValidation("Set-Cookie", CookieName + "=" + session.Cookie.Expose() +
                "; Path=/; HttpOnly; SameSite=Lax" + (Issuer.Scheme == "https" ? "; Secure" : ""));
        }
        session.Last = now;
        foreach (var pending in pendingCodes.Where(entry => entry.Value.Expiry <= now).Select(entry => entry.Key).ToArray())
            pendingCodes.Remove(pending);
        pendingCodes[Digest(code)] = (new(user, selected, session.Id, record.Client.ThirdParty), record.ExpiresAt);
        return response;
    }
}
