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
        public IReadOnlyList<string> RedirectUris { get; init; } = [];
        public bool DPoPBoundAccessTokens { get; init; }
        public AccessTokenFormat AccessTokenFormat => AccessTokenFormat.Opaque;
    }
    private sealed record User(string Id, string Username, JsonObject Claims) : IUser;
    private sealed record State(Action<JsonObject> Login, ManualClock Clock, AuthorizationServer<Client, User> Server, ResourceServer<Client, User> Resource, ResourceServer<Client, User> Bearer);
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
        Check(options, "drop_actor", "access_token_lifetime", "refresh_token_lifetime", "resource_indicators", "dpop", "dpop_nonce", "faults", "require_pkce");
        var faults = options["faults"]?.AsObject() ?? new();
        Check(faults, "user_claims", "can_introspect", "introspection_claims", "client_lookup", "token_lookup");
        var policyFailure = Fault(faults["can_introspect"]);
        var profileFailure = Fault(faults["user_claims"]);
        var claimFailure = Fault(faults["introspection_claims"]);
        var clock = new ManualClock(DateTimeOffset.FromUnixTimeSeconds((long?)seed["clock"] ?? 1767225600));
        var users = new MemoryUserService<User>();
        foreach (var node in seed["users"]?.AsArray() ?? [])
        {
            var row = node!.AsObject();
            Check(row, "id", "username", "password", "claims");
            users.Register(new((string)row["id"]!, (string)row["username"]!, row["claims"]?.AsObject() ?? new()), (string)row["username"]!, new((string)row["password"]!));
        }
        var clients = new MemoryClientService<Client, User>(users);
        bool machines = false, codesEnabled = false, refreshEnabled = false;
        foreach (var node in seed["clients"]!.AsArray())
        {
            var row = node!.AsObject();
            Check(row, "id", "secret", "grant_types", "redirect_uris", "post_logout_redirect_uris", "token_endpoint_auth_method", "access_token_format", "owner_user_id", "dpop_bound_access_tokens");
            if ((string?)row["access_token_format"] is not (null or "opaque")) throw new FormatException("Unsupported access_token_format");
            if ((string?)row["token_endpoint_auth_method"] is not (null or "none" or "client_secret_basic" or "client_secret_post")) throw new FormatException("Unsupported client authentication method");
            var grants = row["grant_types"]!.AsArray().Select(x => GrantType.Parse((string)x!)).ToHashSet();
            if (grants.Any(g => !g.IsKnown)) throw new FormatException("Unknown grant");
            codesEnabled |= grants.Contains(GrantType.AuthorizationCode);
            refreshEnabled |= grants.Contains(GrantType.RefreshToken);
            machines |= grants.Contains(GrantType.ClientCredentials);
            clients.Register(new((string)row["id"]!, grants) { RedirectUris = row["redirect_uris"]?.AsArray().Select(x => (string)x!).ToArray() ?? [], DPoPBoundAccessTokens = (bool?)row["dpop_bound_access_tokens"] ?? false }, row["secret"] is { } secret ? new((string)secret!) : null);
        }
        var clientService = new FaultClients(clients, Fault(faults["client_lookup"]));
        var codes = new MemoryAuthorizationCodeService<Client, User>(clientService, users, clock);
        var login = seed["login"]?.AsObject() ?? new();
        var decisions = new System.Runtime.CompilerServices.ConditionalWeakTable<AuthorizeAuthenticationRequest<Client>, JsonObject>();
        void Login(JsonObject settings)
        {
            Check(settings, "user", "approve", "acr", "amr", "auth_time", "actor");
            Volatile.Write(ref login, settings);
        }
        Login(login);
        var issuer = seed["issuer"] is { } address ? new Uri((string)address!) : origin;
        var drop = (string?)options["drop_actor"];
        if (drop is not (null or "code" or "token")) throw new FormatException("Invalid drop_actor");
        var store = new FaultTokens(new MemoryTokenStore<Client, User>(clientService, users, clock, codes), Fault(faults["token_lookup"]), drop == "token");
        var policy = new DefaultTokenPolicy<Client, User>(clock, options["access_token_lifetime"] is { } access ? TimeSpan.FromSeconds((long)access) : null, options["refresh_token_lifetime"] is { } refresh ? TimeSpan.FromSeconds((long)refresh) : null);
        var resources = options["resource_indicators"]?.AsArray().Select(x => (string)x!).ToHashSet(StringComparer.Ordinal);
        var verifier = (bool?)options["dpop"] == true ? new DpopVerifier(new MemoryDpopReplayStore(clock), clock, (bool?)options["dpop_nonce"] == true ? new Nonces() : null) : null;
        var server = new AuthorizationServer<Client, User>(new()
        {
            Clock = clock,
            ProofVerifier = verifier,
            UserClaimsAsync = (user, scope, auth, _) => { profileFailure(); return Task.FromResult(Profile(user, scope, auth)); },
            AuthorizationCode = codesEnabled ? new() { RequirePkce = (bool?)options["require_pkce"] ?? true, AllowRefreshToken = refreshEnabled } : null,
            RefreshToken = refreshEnabled ? new() { ResourceIndicators = resources != null } : null,
            ClientCredentials = machines ? new() : null,
            ScopesSupported = seed["scopes"] is JsonArray scopes ? Scope.Parse(string.Join(' ', scopes.Select(n => (string)n!))) : null,
            Services = new()
            {
                Issuer = issuer,
                Codes = drop == "code" ? new DroppingCodes(codes) : codes,
                PrepareIdTokenAsync = (token, _) => { profileFailure(); return Task.FromResult(SignIdentity(seed, issuer, clock, token)); },
                AuthenticateUserAsync = async (_, details, ct) =>
                {
                    var config = Volatile.Read(ref login);
                    decisions.Add(details, config);
                    if (config["user"] is not { } id || await users.GetAsync((string)id!, ct).ConfigureAwait(false) is not { } user)
                        throw new OAuth2Exception(ErrorCode.LoginRequired);
                    return new LoginResult<User>(user)
                    {
                        AuthenticationContext = new()
                        {
                            AuthTime = config["auth_time"] is { } at ? DateTimeOffset.FromUnixTimeSeconds((long)at) : clock.GetUtcNow(),
                            Acr = (string?)config["acr"],
                            Amr = config["amr"] is JsonArray arr ? [.. arr.Select(x => (string)x!)] : []
                        },
                        Actor = ReadActor(config["actor"])
                    };
                },
                HandleConsentAsync = (details, _, _, _) =>
                {
                    if (!decisions.TryGetValue(details, out var decision)) throw new InvalidOperationException();
                    var approve = decision["approve"];
                    return Task.FromResult(approve is JsonArray subset ? new ConsentResult { Approved = true, Scope = Scope.Parse(string.Join(' ', subset.Select(x => (string)x!))) } :
                        new ConsentResult { Approved = (string?)approve is null or "requested" });
                },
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
        return new(Login, clock, server, new(store, new() { Clock = clock, PublicOrigin = origin, ProofVerifier = verifier }), new(store, new() { Clock = clock }));
    }

    private static ActorClaim? ReadActor(JsonNode? node) => node == null ? null : new((string)node["sub"]!, (string?)node["client_id"] ?? throw new OAuth2Exception(ErrorCode.ServerError), ReadActor(node["act"]));

    private static JsonObject Profile(User user, Scope? scope, AuthenticationContext? auth)
    {
        var profile = new JsonObject();
        foreach (var field in user.Claims)
        {
            var required = field.Key switch { "name" or "given_name" or "family_name" or "preferred_username" => "profile", "email" or "email_verified" => "email", _ => null };
            if (required != null && scope?.Tokens.Contains(required) == true) profile.Add(field.Key, field.Value?.DeepClone());
        }
        if (auth is { Amr.Length: > 0 }) profile["amr"] = new JsonArray(auth.Amr.Select(x => (JsonNode?)x).ToArray());
        return profile;
    }

    private static Secret? SignIdentity(JsonObject seed, Uri issuer, ManualClock clock, Token<Client, User> token)
    {
        if (seed["signing_keys"] is not JsonArray { Count: > 0 } keys) return null;
        var jwk = keys[0]!;
        using var key = JwsKey.ImportPrivate(new(jwk.ToJsonString()));
        var header = new JsonObject { ["typ"] = "JWT", ["kid"] = (string?)jwk["kid"], ["alg"] = (string?)jwk["alg"] };
        var now = clock.GetUtcNow().ToUnixTimeSeconds();
        var fields = new JsonObject { ["iss"] = issuer.OriginalString, ["sub"] = token.User!.Id, ["aud"] = token.Client.Id, ["iat"] = now, ["exp"] = now + 3600 };
        if (token.Nonce != null) fields["nonce"] = token.Nonce;
        if (token.AuthenticationContext?.AuthTime is { } time) fields["auth_time"] = time.ToUnixTimeSeconds();
        if (token.AuthenticationContext?.Acr is { } acr) fields["acr"] = acr;
        foreach (var pair in Profile(token.User, token.Scope, token.AuthenticationContext)) fields.Add(pair.Key, pair.Value?.DeepClone());
        static JsonObject Actor(ActorClaim actor)
        {
            var value = new JsonObject { ["sub"] = actor.Sub, ["client_id"] = actor.ClientId };
            if (actor.Act != null) value["act"] = Actor(actor.Act);
            return value;
        }
        if (token.Actor != null) fields["act"] = Actor(token.Actor);
        return key.Sign(JsonElement.Parse(header.ToJsonString()), JsonElement.Parse(fields.ToJsonString()));
    }

    internal void Map(WebApplication app)
    {
        app.Lifetime.ApplicationStarted.Register(() => origin = new Uri(app.Urls.Single()));
        app.MapGet("/__resource/bearer-only", EndpointAsync);
        app.MapPost("/__conformance/login", ControlAsync);
        app.MapMethods("/userinfo", ["GET", "POST"], EndpointAsync);
        app.MapMethods("/authorize", ["GET", "POST"], EndpointAsync);
        app.MapPost("/__conformance/reset", ControlAsync);
        app.MapPost("/__conformance/clock", ControlAsync);
        app.MapPost("/revoke", EndpointAsync);
        app.MapPost("/introspect", EndpointAsync);
        app.MapPost("/token", EndpointAsync);
        app.MapFallback("/token", context => { context.Response.StatusCode = 405; context.Response.Headers.Allow = "POST"; return Task.CompletedTask; });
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
            if (context.Request.Path == "/__conformance/login")
            {
                (current ?? throw new FormatException("Reset first")).Login(body);
                context.Response.StatusCode = 204; return;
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
        using var message = new HttpRequestMessage(HttpMethod.Parse(request.Method), new Uri(origin!, request.Path.Value + request.QueryString.Value));
        foreach (var pair in request.Headers) message.Headers.TryAddWithoutValidation(pair.Key, pair.Value.ToArray());
        if (request.ContentType != null)
        {
            message.Content = new StreamContent(request.Body);
            message.Content.Headers.TryAddWithoutValidation("Content-Type", request.ContentType);
        }
        HttpResponseMessage response;
        if (request.Path == "/authorize") response = await state.Server.HandleAuthorizeRequestAsync(message, ct).ConfigureAwait(false);
        else if (request.Path == "/userinfo") response = await state.Server.HandleUserInfoRequestAsync(message, ct).ConfigureAwait(false);
        else if (request.Path == "/introspect") response = await state.Server.HandleIntrospectionRequestAsync(message, ct).ConfigureAwait(false);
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
