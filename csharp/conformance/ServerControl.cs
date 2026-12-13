using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Udibo.OAuth2;
using Udibo.OAuth2.Testing;

internal sealed partial class ServerControl
{
    private sealed class Nonces : IDpopNoncePolicy
    {
        private readonly string value = Guid.NewGuid().ToString("N");
        public Task<string> IssueAsync(CancellationToken cancellationToken = default) => Task.FromResult(value);
        public Task<bool> CheckAsync(string nonce, CancellationToken cancellationToken = default) => Task.FromResult(value == nonce);
        public Task<bool> RequiredAsync(IClient? client, CancellationToken cancellationToken = default) => Task.FromResult(true);
    }
    private Uri? origin;
    private sealed record Client(string Id, IReadOnlySet<GrantType> Grants) : IClient
    {
        public bool DPoPBoundAccessTokens { get; init; }
        public AccessTokenFormat AccessTokenFormat => AccessTokenFormat.Opaque;
    }
    private sealed record User(string Id) : IUser;
    private sealed record State(ManualClock Clock, AuthorizationServer<Client, User> Server, ResourceServer<Client, User> Resource, ResourceServer<Client, User> Bearer);
    private volatile State? current;
    private static void Check(JsonObject value, params ReadOnlySpan<string> names)
    {
        foreach (var field in value)
            if (!names.Contains(field.Key)) throw new FormatException("Unsupported seed field " + field.Key);
    }
    private static State Build(JsonObject seed, Uri origin)
    {
        Check(seed, "$comment", "clock", "issuer", "scopes", "signing_keys", "clients", "users", "login", "options");
        var options = seed["options"]?.AsObject() ?? new();
        Check(options, "access_token_lifetime", "refresh_token_lifetime", "resource_indicators", "dpop", "dpop_nonce", "faults");
        var faults = options["faults"]?.AsObject() ?? new();
        Check(faults, "can_introspect", "introspection_claims", "client_lookup", "token_lookup");
        var policyFailure = Fault(faults["can_introspect"]);
        var claimFailure = Fault(faults["introspection_claims"]);
        var clock = new ManualClock(DateTimeOffset.FromUnixTimeSeconds((long?)seed["clock"] ?? 1767225600));
        var users = new MemoryUserService<User>();
        foreach (var node in seed["users"]?.AsArray() ?? [])
        {
            var row = node!.AsObject();
            Check(row, "id", "username", "password", "claims");
            users.Register(new((string)row["id"]!), (string)row["username"]!, new((string)row["password"]!));
        }
        var clients = new MemoryClientService<Client, User>(users);
        bool machines = false;
        foreach (var node in seed["clients"]!.AsArray())
        {
            var row = node!.AsObject();
            Check(row, "id", "secret", "grant_types", "redirect_uris", "post_logout_redirect_uris", "token_endpoint_auth_method", "access_token_format", "owner_user_id", "dpop_bound_access_tokens");
            if ((string?)row["access_token_format"] is not (null or "opaque")) throw new FormatException("Unsupported access_token_format");
            if ((string?)row["token_endpoint_auth_method"] is not (null or "none" or "client_secret_basic" or "client_secret_post")) throw new FormatException("Unsupported client authentication method");
            var grants = row["grant_types"]!.AsArray().Select(x => GrantType.Parse((string)x!)).ToHashSet();
            if (grants.Any(g => !g.IsKnown)) throw new FormatException("Unknown grant");
            machines |= grants.Contains(GrantType.ClientCredentials);
            clients.Register(new((string)row["id"]!, grants) { DPoPBoundAccessTokens = (bool?)row["dpop_bound_access_tokens"] ?? false }, row["secret"] is { } secret ? new((string)secret!) : null);
        }
        var clientService = new FaultClients(clients, Fault(faults["client_lookup"]));
        var store = new FaultTokens(new MemoryTokenStore<Client, User>(clientService, users, clock), Fault(faults["token_lookup"]));
        var policy = new DefaultTokenPolicy<Client, User>(clock, options["access_token_lifetime"] is { } access ? TimeSpan.FromSeconds((long)access) : null, options["refresh_token_lifetime"] is { } refresh ? TimeSpan.FromSeconds((long)refresh) : null);
        var resources = options["resource_indicators"]?.AsArray().Select(x => (string)x!).ToHashSet(StringComparer.Ordinal);
        var verifier = (bool?)options["dpop"] == true ? new DpopVerifier(new MemoryDpopReplayStore(clock), clock, (bool?)options["dpop_nonce"] == true ? new Nonces() : null) : null;
        var server = new AuthorizationServer<Client, User>(new()
        {
            Clock = clock,
            ProofVerifier = verifier,
            ClientCredentials = machines ? new() : null,
            ScopesSupported = seed["scopes"] is JsonArray scopes ? Scope.Parse(string.Join(' ', scopes.Select(n => (string)n!))) : null,
            Services = new()
            {
                Issuer = seed["issuer"] is { } issuer ? new Uri((string)issuer!) : origin,
                TokenEndpoint = new(origin, "/token"),
                AcceptResourceAsync = resources == null ? null : (_, _, resource, _, _, _) => Task.FromResult(resource == null || resources.Contains(resource)),
                CanIntrospectAsync = (_, _, _) => { policyFailure(); return Task.FromResult(true); },
                IntrospectionClaimsAsync = (_, _) => { claimFailure(); return Task.FromResult(new JsonObject()); },
                Clients = clientService,
                Tokens = store,
                Policy = policy,
                Generator = new OpaqueTokenGenerator<Client, User>()
            }
        });
        return new(clock, server, new(store, new() { Clock = clock, PublicOrigin = origin, ProofVerifier = verifier }), new(store, new() { Clock = clock }));
    }

    internal void Map(WebApplication app)
    {
        app.Lifetime.ApplicationStarted.Register(() => origin = new Uri(app.Urls.Single()));
        app.MapGet("/__resource/bearer-only", EndpointAsync);
        app.MapPost("/__conformance/reset", ControlAsync);
        app.MapPost("/__conformance/clock", ControlAsync);
        app.MapPost("/revoke", EndpointAsync);
        app.MapPost("/introspect", EndpointAsync);
        app.MapPost("/token", EndpointAsync);
        app.MapGet("/__resource", EndpointAsync);
    }

    private async Task ControlAsync(HttpContext context)
    {
        var ct = context.RequestAborted;
        context.Response.ContentType = "application/json";
        try
        {
            var body = (await JsonNode.ParseAsync(context.Request.Body, documentOptions: new() { AllowDuplicateProperties = false }, cancellationToken: ct).ConfigureAwait(false))!.AsObject();
            if (context.Request.Path == "/__conformance/reset")
            {
                current = null;
                current = Build(body, origin!);
                context.Response.StatusCode = 204;
                return;
            }
            var clock = current?.Clock ?? throw new FormatException("Reset first");
            if (body.Count == 1 && body["advance"] is { } delta && (long)delta > 0) clock.Advance(TimeSpan.FromSeconds((long)delta));
            else if (body.Count == 1 && body["set"] is { } time) clock.Set(DateTimeOffset.FromUnixTimeSeconds((long)time));
            else throw new FormatException("Invalid clock change");
            await context.Response.WriteAsync(new JsonObject { ["now"] = clock.GetUtcNow().ToUnixTimeSeconds() }.ToJsonString(), ct).ConfigureAwait(false);
        }
        catch (Exception error) when (error is FormatException or InvalidOperationException or JsonException or ArgumentException or NullReferenceException or OverflowException)
        {
            context.Response.StatusCode = 400;
            await context.Response.WriteAsync(new JsonObject { ["error"] = "invalid_request", ["error_description"] = error is FormatException ? error.Message : "Invalid seed or clock" }.ToJsonString(), ct).ConfigureAwait(false);
        }
    }

    private async Task EndpointAsync(HttpContext context)
    {
        if (current is not { } state) { context.Response.StatusCode = 503; return; }
        var ct = context.RequestAborted;
        var request = context.Request;
        using var message = new HttpRequestMessage(HttpMethod.Parse(request.Method), new Uri(origin!, request.Path.Value));
        foreach (var pair in request.Headers) message.Headers.TryAddWithoutValidation(pair.Key, pair.Value.ToArray());
        if (request.ContentType != null)
        {
            message.Content = new StreamContent(request.Body);
            message.Content.Headers.TryAddWithoutValidation("Content-Type", request.ContentType);
        }
        HttpResponseMessage response;
        if (request.Path == "/introspect") response = await state.Server.HandleIntrospectionRequestAsync(message, ct).ConfigureAwait(false);
        else if (request.Path == "/revoke") response = await state.Server.HandleRevocationRequestAsync(message, ct).ConfigureAwait(false);
        else if (request.Path == "/token") response = await state.Server.HandleTokenRequestAsync(message, ct).ConfigureAwait(false);
        else
        {
            var resource = request.Path == "/__resource" ? state.Resource : state.Bearer;
            try
            {
                var auth = await resource.AuthenticateAsync(message, cancellationToken: ct).ConfigureAwait(false);
                context.Response.ContentType = "application/json";
                await context.Response.WriteAsync(new JsonObject { ["client_id"] = auth.Client.Id, ["sub"] = auth.User?.Id, ["scope"] = auth.Scope?.ToString() }.ToJsonString(), ct).ConfigureAwait(false);
                return;
            }
            catch (OAuth2Exception e) { response = resource.CreateErrorResponse(e, ct); }
        }
        using (response)
        {
            context.Response.StatusCode = (int)response.StatusCode;
            foreach (var header in response.Headers.Concat(response.Content.Headers)) context.Response.Headers[header.Key] = header.Value.ToArray();
            await response.Content.CopyToAsync(context.Response.Body, ct).ConfigureAwait(false);
        }
    }
}
