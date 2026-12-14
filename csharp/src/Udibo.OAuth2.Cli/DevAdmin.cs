using System.Net;
using System.Text;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Cli;

internal static partial class Program
{
    private sealed partial class DevState
    {
        private static HttpResponseMessage Json(JsonObject body) => new(HttpStatusCode.OK) { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json") };
        private static JsonObject Person(DevUser user) => new() { ["id"] = user.Id, ["username"] = user.Username };
        private static JsonArray Strings(IEnumerable<string> values) => new(values.Select(s => (JsonNode?)s).ToArray());

        private async Task<HttpResponseMessage> AdminAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.Headers.Contains("Origin") || !request.Headers.TryGetValues("x-admin-token", out var tokens) || !config.Admin.MatchesPresented(tokens.Single())) return new(HttpStatusCode.Forbidden);
            if (request.RequestUri!.AbsolutePath == "/__admin/state")
            {
                if (request.Method != HttpMethod.Get) return new(HttpStatusCode.MethodNotAllowed);
                int count;
                lock (gate) count = sessions.Count;
                return Json(new()
                {
                    ["issuer"] = issuer.OriginalString,
                    ["sessions"] = count,
                    ["users"] = new JsonArray(config.Users.Values.Select(Person).ToArray()),
                    ["clients"] = new JsonArray(config.Clients.Values.Select(c =>
                    {
                        var item = new JsonObject
                        {
                            ["id"] = c.Id,
                            ["confidential"] = c.Secret is not null,
                            ["redirectUris"] = Strings(c.RedirectUris),
                            ["grants"] = Strings(c.Grants.Select(g => g.ToString())),
                            ["accessTokenFormat"] = c.AccessTokenFormat == AccessTokenFormat.Opaque ? "opaque" : "jwt"
                        }; if (c.AccessTokenFormat != AccessTokenFormat.Opaque) item["audience"] = c.Audience ?? c.Id; return item;
                    }).ToArray())
                });
            }
            if (request.Method != HttpMethod.Post) return new(HttpStatusCode.MethodNotAllowed);
            if (request.Content == null || Parse(await request.Content.ReadAsStringAsync(ct).ConfigureAwait(false)) is not JsonObject body) return new(HttpStatusCode.BadRequest);
            var user = Read(body, "userId") is { } id ? config.Users.GetValueOrDefault(id) : config.Users.Values.FirstOrDefault(u => u.Username == Read(body, "username"));
            if (user == null) return new(HttpStatusCode.BadRequest);
            if (request.RequestUri.AbsolutePath == "/__admin/session")
            {
                var session = NewSession(user, null);
                var result = Json(new() { ["sessionId"] = session.Expose(), ["cookie"] = Cookie, ["user"] = Person(user) });
                result.Headers.TryAddWithoutValidation("Set-Cookie", CookieHeader(session.Expose()));
                return result;
            }
            if (Read(body, "clientId") is not { } name || !config.Clients.TryGetValue(name, out var client) || !client.Grants.Contains(GrantType.AuthorizationCode)) return new(HttpStatusCode.BadRequest);
            var redirect = Read(body, "redirectUri") ?? client.RedirectUris[0];
            var verifier = Pkce.GenerateVerifier();
            using var query = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["response_type"] = "code",
                ["client_id"] = name,
                ["redirect_uri"] = redirect,
                ["scope"] = Read(body, "scope") ?? config.Scopes.ToString(),
                ["state"] = Pkce.GenerateVerifier().Expose(),
                ["code_challenge"] = Pkce.Challenge(verifier),
                ["code_challenge_method"] = "S256"
            });
            using var authorize = new HttpRequestMessage(HttpMethod.Get, new Uri(issuer, "/authorize?" + await query.ReadAsStringAsync(ct).ConfigureAwait(false)));
            authorize.Options.Set(AdminUser, user);
            using var response = await server.HandleAuthorizeRequestAsync(authorize, ct).ConfigureAwait(false);
            if (response.Headers.Location is not { IsAbsoluteUri: true, Query.Length: > 1 } location || !ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(location.Query[1..])).ToDictionary(StringComparer.Ordinal).TryGetValue("code", out var code)) return new(HttpStatusCode.BadRequest);
            var fields = new Dictionary<string, string> { ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = redirect, ["client_id"] = name, ["code_verifier"] = verifier.Expose() };
            if (client.Secret is not null) fields["client_secret"] = client.Secret.Expose();
            using var redeem = new HttpRequestMessage(HttpMethod.Post, new Uri(issuer, "/token")) { Content = new FormUrlEncodedContent(fields) };
            return await server.HandleTokenRequestAsync(redeem, ct).ConfigureAwait(false);
        }
    }
}
