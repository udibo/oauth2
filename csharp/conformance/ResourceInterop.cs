using Microsoft.AspNetCore.Authentication;
using System.Text.Json.Nodes;
using Udibo.OAuth2;
using Udibo.OAuth2.AspNetCore;
using Udibo.OAuth2.Testing;

// Runs only against the TypeScript fixture issuer selected on the command line.
internal sealed class ResourceInterop
{
    private sealed record Client(string Id) : IClient;
    private sealed record User(string Id) : IUser;
    private readonly ResourceServer<Client, User> proofs;
    private readonly ResourceServer<Client, User> bearer;
    private readonly Uri issuer;

    internal ResourceInterop(WebApplicationBuilder builder, Uri issuer, HttpClient http)
    {
        if (issuer.Scheme != "http" || issuer.Host != "127.0.0.1" || issuer.OriginalString != issuer.GetLeftPart(UriPartial.Authority))
            throw new ArgumentException("Expected the local fixture issuer.", nameof(issuer));
        this.issuer = issuer;
        var clock = new ManualClock(DateTimeOffset.FromUnixTimeSeconds(1767225600));
        var mapping = new AccessTokenMapping<Client, User>
        {
            GetClientAsync = (claims, _) => Task.FromResult<Client?>(new(claims.GetProperty("client_id").GetString()!)),
            GetUserAsync = (claims, _) => Task.FromResult<User?>(claims.TryGetProperty("sub", out var sub) && sub.GetString() != claims.GetProperty("client_id").GetString() ? new(sub.GetString()!) : null)
        };
        var reader = new CombinedTokenReader<Client, User>(
            new JwksTokenReader<Client, User>(new() { Issuer = issuer, Audience = "service", TrustedHttpClient = http, Clock = clock }, mapping),
            new IntrospectionTokenReader<Client, User>(new(issuer, "/introspect"), "service", new("service-secret"), mapping, http, clock));
        proofs = new(reader, new() { Clock = clock, PublicOrigin = issuer, ProofVerifier = new(new MemoryDpopReplayStore(clock), clock) });
        bearer = new(reader, new() { Clock = clock });
        builder.Services.AddAuthentication().AddUdiboOAuth2ResourceServer(proofs, "Proof").AddUdiboOAuth2ResourceServer(bearer, "Bearer");
        builder.Services.AddAuthorizationBuilder();
    }

    internal void Map(WebApplication app)
    {
        app.UseAuthentication();
        app.UseAuthorization();
        foreach (var path in new[] { "/__resource", "/__resource/bearer-only" })
        {
            app.MapGet(path, HandleAsync);
        }
    }

    private async Task HandleAsync(HttpContext context)
    {
        var request = context.Request;
        var ct = context.RequestAborted;
        bool plain = request.Path == "/__resource/bearer-only";
        var server = plain ? bearer : proofs;
        string? client, user, scope;
        if (request.Query.ContainsKey("core"))
        {
            using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(issuer, request.Path.Value!));
            foreach (var pair in request.Headers) message.Headers.TryAddWithoutValidation(pair.Key, pair.Value.ToArray());
            try
            {
                var auth = await server.AuthenticateAsync(message, cancellationToken: ct).ConfigureAwait(false);
                client = auth.Client.Id;
                user = auth.User?.Id;
                scope = auth.Scope?.ToString();
            }
            catch (OAuth2Exception error)
            {
                using var response = server.CreateErrorResponse(error, ct);
                context.Response.StatusCode = (int)response.StatusCode;
                foreach (var header in response.Headers.Concat(response.Content.Headers)) context.Response.Headers[header.Key] = header.Value.ToArray();
                await response.Content.CopyToAsync(context.Response.Body, ct).ConfigureAwait(false);
                return;
            }
        }
        else
        {
            var scheme = plain ? "Bearer" : "Proof";
            var auth = await context.AuthenticateAsync(scheme).ConfigureAwait(false);
            if (!auth.Succeeded) { await context.ChallengeAsync(scheme).ConfigureAwait(false); return; }
            client = auth.Principal.FindFirst("client_id")?.Value;
            user = auth.Principal.Identity?.Name;
            if (user == client) user = null;
            scope = string.Join(' ', auth.Principal.FindAll("scope").Select(c => c.Value));
        }
        context.Response.ContentType = "application/json";
        await context.Response.WriteAsync(new JsonObject { ["client_id"] = client, ["sub"] = user, ["scope"] = scope }.ToJsonString(), ct).ConfigureAwait(false);
    }
}
