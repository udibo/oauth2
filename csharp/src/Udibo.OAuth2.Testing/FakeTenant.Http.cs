using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Testing;

public sealed partial class FakeTenant
{
    /// <summary>Create a caller-owned HTTP client confined to this test issuer.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA2000", Justification = "The HttpClient owns and disposes the handler.")]
    public HttpClient CreateHttpClient() => new(new LocalHttpMessageHandler(Issuer, HandleAsync)) { BaseAddress = Issuer };

    private static HttpResponseMessage Json(JsonObject body, int status = 200) => new((HttpStatusCode)status)
    {
        Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json")
    };
    private static HttpResponseMessage Problem(int status, string message, JsonObject? fields = null)
    {
        fields ??= new();
        fields["status"] = status;
        fields["detail"] = message;
        return new((HttpStatusCode)status) { Content = new StringContent(fields.ToJsonString(), Encoding.UTF8, "application/problem+json") };
    }
    private static string? First(string query, string field) => ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(query)).FirstOrDefault(p => p.Key == field).Value;
    private static HttpResponseMessage NoStore(HttpResponseMessage response)
    {
        response.Headers.CacheControl = new() { NoStore = true };
        return response;
    }

    private async Task<HttpResponseMessage> HandleAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var path = request.RequestUri!.AbsolutePath;
            if (path == "/api/oauth2/authorize") return await AuthorizeAsync(request, cancellationToken).ConfigureAwait(false);
            if (path == "/api/oauth2/revoke" && request.Content != null) return await RevokeAsync(request, cancellationToken).ConfigureAwait(false);
            if (path == "/api/oauth2/token" && request.Content != null)
            {
                var text = await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                var refresh = First(text, "grant_type") == "refresh_token";
                if (First(text, "organization_id") is { Length: > 0 } && !refresh)
                    return new OAuth2Exception(ErrorCode.InvalidRequest, new() { Message = "organization_id is only accepted on the refresh_token grant" }).ToOAuth2Response();
                var previous = refresh ? First(text, "refresh_token") : null;
                var code = First(text, "grant_type") == "authorization_code" ? First(text, "code") : null;
                var binding = code != null ? pendingCodes.GetValueOrDefault(Digest(code)).Binding :
                    previous == null ? null : credentials.GetValueOrDefault(Digest(previous));
                issuingOrganization = binding?.Organization;
                var session = binding?.Session == null ? null : sessions.GetValueOrDefault(binding.Session);
                if (binding is { Session: not null, ThirdParty: false } && session == null)
                    return new OAuth2Exception(ErrorCode.InvalidGrant).ToOAuth2Response();
                var last = refresh && binding is { ThirdParty: false } ? session?.Access.SingleOrDefault() : null;
                var response = await server.HandleAsync(request, cancellationToken).ConfigureAwait(false);
                if (!response.IsSuccessStatusCode && last is not null && await server.Tokens.GetTokenAsync(last.Expose(), CancellationToken.None).ConfigureAwait(false) == null)
                    await EndAsync(session!).ConfigureAwait(false);
                if (response.IsSuccessStatusCode && binding != null)
                {
                    if (code != null) pendingCodes.Remove(Digest(code));
                    var data = JsonNode.Parse(await response.Content.ReadAsStringAsync(CancellationToken.None).ConfigureAwait(false))!;
                    var access = new Secret((string)data["access_token"]!);
                    if (session != null)
                    {
                        if (!binding.ThirdParty)
                        {
                            if (code != null)
                                foreach (var old in session.Access)
                                    await server.Tokens.RevokeAsync(old.Expose(), TokenTypeHint.AccessToken, CancellationToken.None).ConfigureAwait(false);
                            session.Access.Clear();
                            session.Access.Add(access);
                        }
                        session.Last = clock.GetUtcNow();
                    }
                    credentials[Digest(access.Expose())] = binding;
                    if ((string?)data["refresh_token"] is { } fresh) credentials[Digest(fresh)] = binding;
                }
                return response;
            }
            if (path != "/api/oauth2/userinfo" && (!path.StartsWith("/api/", StringComparison.Ordinal) || path.StartsWith("/api/oauth2/", StringComparison.Ordinal)))
                return await server.HandleAsync(request, cancellationToken).ConfigureAwait(false);
            if (!path.StartsWith("/api/organizations", StringComparison.Ordinal) && !path.StartsWith("/api/account", StringComparison.Ordinal) && path != "/api/oauth2/userinfo" && !(path is "/api/memberships" or "/api/resource-grants" or "/api/organizations" or "/api/account" && request.Method == HttpMethod.Get || path is "/api/check" or "/api/check/batch" && request.Method == HttpMethod.Post)) return Problem(404, "No such route");
            var resourceServer = new ResourceServer<App, Person>(server.Tokens, new() { Clock = clock, UseProblemDetails = true });
            Token<App, Person> token;
            try { token = (await resourceServer.AuthenticateAsync(request, cancellationToken: cancellationToken).ConfigureAwait(false)).Token; }
            catch (OAuth2Exception error) { return NoStore(resourceServer.CreateErrorResponse(error, cancellationToken)); }
            if (path == "/api/oauth2/userinfo")
            {
                if (token.User == null) return resourceServer.CreateErrorResponse(new OAuth2Exception(ErrorCode.AccessDenied, new() { Message = "client credentials have no end user" }), cancellationToken);
                return await server.HandleAsync(request, cancellationToken).ConfigureAwait(false);
            }
            if (path == "/api/resource-grants")
            {
                var listing = ResourceGrants(token, request.RequestUri);
                listing.Headers.CacheControl = new() { NoStore = true };
                return listing;
            }
            if (token.User == null) return NoStore(Problem(403, "A machine credential has no self to answer for.", new() { ["reason"] = "machine_token" }));
            var raw = token.AccessToken.Expose();
            if (token.User is not { } user || !credentials.TryGetValue(Digest(raw), out var current)) return Problem(403, "Person required");
            if (path == "/api/organizations" || path.StartsWith("/api/organizations/", StringComparison.Ordinal))
                return NoStore(Organizations(user, request, await BodyAsync(request, cancellationToken).ConfigureAwait(false)));
            if (path.StartsWith("/api/account", StringComparison.Ordinal)) return NoStore(await AccountAsync(user, current, request, cancellationToken).ConfigureAwait(false));
            if (path == "/api/memberships" && request.Method == HttpMethod.Get)
            {
                var memberships = new JsonArray();
                foreach (var org in organizations.Values.Where(o => o.Members.ContainsKey(user.Id)))
                    memberships.Add((JsonNode)new JsonObject { ["org_id"] = org.Id, ["org_slug"] = org.Slug, ["name"] = org.Name, ["roles"] = Strings(org.Roles[user.Id]) });
                return Json(new() { ["memberships"] = memberships, ["cursor"] = null });
            }
            if (path is "/api/check" or "/api/check/batch" && request.Method == HttpMethod.Post)
            {
                JsonObject? body = null;
                try
                {
                    if (request.Content != null) body = JsonNode.Parse(await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false), new JsonNodeOptions(), new JsonDocumentOptions { AllowDuplicateProperties = false }) as JsonObject;
                }
                catch (JsonException) { return Problem(400, "Invalid JSON"); }
                return Check(user, current, body ?? new(), path.EndsWith("/batch", StringComparison.Ordinal));
            }
            return Problem(404, "No such route");
        }
        finally { issuingOrganization = null; gate.Release(); }
    }

    private static string? Text(JsonNode? node) => node is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;
    private static string[]? List(JsonNode? node, int limit)
    {
        if (node is not JsonArray array || array.Count == 0 || array.Count > limit) return null;
        var values = new string[array.Count];
        for (int i = 0; i < array.Count; i++)
        {
            if (Text(array[i]) is not { Length: > 0 } item) return null;
            values[i] = item;
        }
        return values;
    }
    private HttpResponseMessage Check(Person user, Binding current, JsonObject body, bool batch)
    {
        var asked = Text(body["permissions"]) is { Length: > 0 } single ? [single] : List(body["permissions"], 50);
        if (asked == null) return Problem(400, "Invalid permissions");
        JsonObject Answer(HashSet<string> held)
        {
            var answer = new JsonObject();
            foreach (var permission in asked) answer[permission] = held.Contains(permission);
            return answer;
        }
        HttpResponseMessage Result(JsonObject? resource, JsonObject results) => Json(new() { ["subject"] = user.Id, ["resource"] = resource, ["results"] = results });
        HttpResponseMessage Organization(Org? org) => Result(org == null ? null : new() { ["type"] = "organization", ["id"] = org.Id }, Answer(Permissions(user, org)));
        if (!batch && !body.ContainsKey("resource")) return Organization(Current(user.Id, current.Organization));
        if (body["resource"] is not JsonObject target || Text(target["type"]) is not { } type) return Problem(400, "Invalid resource");
        var id = Text(target["id"]);
        if (!batch && id == null) return Problem(400, "Invalid resource id");
        if (!batch && type == "organization") return organizations.TryGetValue(id!, out var org) ? Organization(org) : Problem(404, "Organization not found");
        if (!types.Contains(type)) return Problem(400, "Unknown resource type");
        JsonObject For(string key)
        {
            var held = Permissions(user, null);
            foreach (var grant in grants.Where(g => g.Resource.Type == type && g.Resource.Id == key))
                if (grant.Organization ? Current(user.Id, grant.Subject) != null : grant.Subject == user.Id) held.UnionWith(grant.Permissions);
            held.ExceptWith(removed);
            return Answer(held);
        }
        if (!batch) return Result(new() { ["type"] = type, ["id"] = id }, For(id!));
        if (List(target["ids"], 100) is not { } ids) return Problem(400, "Invalid resource ids");
        var results = new JsonObject();
        foreach (var key in ids) results[key] = For(key);
        return Result(new() { ["type"] = type }, results);
    }

    /// <inheritdoc/>
    public void Dispose() => gate.Dispose();
}
