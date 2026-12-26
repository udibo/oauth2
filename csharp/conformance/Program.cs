using Udibo.OAuth2.Testing;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Udibo.OAuth2;

int port = 0;
Uri? resourceIssuer = null;
bool exitWithInput = false;
bool bff = false, serverMode = false, adapter = false, identity = false;
for (int i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--resource-issuer": resourceIssuer = new Uri(args[++i]); break;
        case "--exit-with-stdin": exitWithInput = true; break;
        case "--bff-aspnet": bff = adapter = true; break;
        case "--bff": bff = true; break;
        case "--identity": identity = true; break;
        case "--aspnet": serverMode = adapter = true; break;
        case "--server": serverMode = true; break;
        case "--port": port = int.Parse(args[++i], CultureInfo.InvariantCulture); break;
        default: throw new ArgumentException("Unknown harness argument.");
    }
}
var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
builder.WebHost.UseKestrelCore().ConfigureKestrel(o => { o.Listen(System.Net.IPAddress.Loopback, port); o.Limits.MaxRequestBodySize = 1048576; });
builder.Services.AddRouting();
builder.Logging.ClearProviders();
using var handler = new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false };
using var http = new HttpClient(handler, false) { Timeout = Timeout.InfiniteTimeSpan };
var resources = resourceIssuer == null ? null : new ResourceInterop(builder, resourceIssuer, http);
var serverControl = new ServerControl();
if (adapter && serverMode) ServerControl.RegisterAdapter(builder.Services);
var app = builder.Build();
await using var lifetime = app.ConfigureAwait(false);
resources?.Map(app);
using var control = new ClientControl(http);
if (bff) new BffControl().Map(app, adapter);
else if (identity) new IdentityControl().Map(app);
else if (serverMode) serverControl.Map(app, adapter);
else app.MapPost("/__conformance/clock", control.HandleAsync);
if (!identity && !bff) app.MapPost("/__conformance/client/{command}", control.HandleAsync);
if (!bff) app.MapFallback(async context =>
{
    context.Response.StatusCode = 503;
    context.Response.ContentType = "application/json";
    await context.Response.WriteAsync("""{"error":"not_seeded"}""", context.RequestAborted).ConfigureAwait(false);
});
await app.StartAsync().ConfigureAwait(false);
Console.WriteLine("Listening on " + app.Urls.Single());
if (exitWithInput) _ = Task.Run(async () =>
{
    var buffer = new char[256];
    while (await Console.In.ReadAsync(buffer.AsMemory(), app.Lifetime.ApplicationStopping).ConfigureAwait(false) > 0) { }
    app.Lifetime.StopApplication();
});
await app.WaitForShutdownAsync().ConfigureAwait(false);

internal sealed class ClientControl(HttpClient http) : IDisposable
{
    private readonly SemaphoreSlim serial = new(1);
    private readonly ManualClock clock = new(DateTimeOffset.FromUnixTimeSeconds(1767225600));
    private DirectClient? client;
    private DpopKey? key;
    private MemoryTokenStorage tokens = new();
    private DeviceAuthorizationResponse? device;
    private MemoryRefreshTokenStorage refresh = new();

    public void Dispose() { key?.Dispose(); serial.Dispose(); }
    internal async Task HandleAsync(HttpContext context)
    {
        var ct = context.RequestAborted;
        await serial.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            context.Response.ContentType = "application/json";
            var body = await JsonNode.ParseAsync(context.Request.Body, documentOptions: new() { AllowDuplicateProperties = false }, cancellationToken: ct).ConfigureAwait(false);
            var result = await RunAsync((string?)context.Request.RouteValues["command"] ?? "clock", body!.AsObject(), ct).ConfigureAwait(false);
            await context.Response.WriteAsync(result.ToJsonString(), ct).ConfigureAwait(false);
        }
        catch (Exception e) when (e is UpstreamOAuth2Exception or JsonException or ArgumentException or InvalidOperationException or FormatException or HttpRequestException)
        {
            context.Response.StatusCode = 400;
            string code = e is UpstreamOAuth2Exception upstream && upstream.Code != ErrorCode.TemporarilyUnavailable ? upstream.Code.ToString() : "client_error";
            var error = new JsonObject { ["error"] = code, ["error_description"] = "Client command refused." };
            await context.Response.WriteAsync(error.ToJsonString(), ct).ConfigureAwait(false);
        }
        finally { serial.Release(); }
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Globalization", "CA1308", Justification = "Harness JSON keys use lower-case ASCII HTTP header names.")]
    private async Task<JsonObject> RunAsync(string command, JsonObject body, CancellationToken cancellationToken)
    {
        if (command == "clock")
        {
            if (body.Count != 1) throw new ArgumentException("One clock operation required.");
            if (body["set"] is { } instant) clock.Set(DateTimeOffset.FromUnixTimeSeconds(instant.GetValue<long>()));
            else if (body["advance"]?.GetValue<int>() is > 0 and var seconds) clock.Advance(TimeSpan.FromSeconds(seconds));
            else throw new ArgumentException("Invalid clock change.");
            return new() { ["now"] = clock.GetUtcNow().ToUnixTimeSeconds() };
        }
        if (command is "reset" or "configure")
        {
            key?.Dispose(); key = null;
            client = null;
            tokens = new(); device = null; refresh = new();
            if (command == "reset") { clock.Set(DateTimeOffset.FromUnixTimeSeconds(1767225600)); return new(); }
            static Uri? Address(JsonNode? value) => value == null ? null : new Uri(value.GetValue<string>(), UriKind.Absolute);
            AuthorizationServerEndpoints? endpoints = null;
            if (body["endpoints"] is JsonObject fixedUrls)
            {
                foreach (var (name, _) in fixedUrls)
                    if (name is not ("authorization" or "token" or "jwks" or "device_authorization")) throw new ArgumentException("Unsupported endpoint.");
                endpoints = new() { Authorization = Address(fixedUrls["authorization"]), Token = Address(fixedUrls["token"]), Jwks = Address(fixedUrls["jwks"]), DeviceAuthorization = Address(fixedUrls["device_authorization"]) };
            }
            foreach (var (name, _) in body)
                if (name is not ("client_id" or "client_secret" or "issuer" or "redirect_uri" or "token_endpoint_auth_method" or "dpop" or "timeout_ms" or "allow_private_network" or "endpoints")) throw new ArgumentException("Unsupported client option.");
            if (body["dpop"]?.GetValue<bool>() == true) key = DpopKey.Generate(clock);
            client = new(new()
            {
                Issuer = Address(body["issuer"]) ?? throw new ArgumentException("Missing issuer."),
                ClientId = body["client_id"]?.GetValue<string>() ?? throw new ArgumentException("Missing client ID."),
                ClientSecret = body["client_secret"] is { } secret ? new Secret(secret.GetValue<string>()) : null,
                AuthenticationMethod = body["token_endpoint_auth_method"] is { } method ? ClientAuthenticationMethod.Parse(method.GetValue<string>()) : null,
                Clock = clock,
                ProofKey = key,
                RedirectUri = Address(body["redirect_uri"]),
                Endpoints = endpoints,
                TokenStorage = tokens,
                RefreshTokenStorage = refresh,
                TrustedHttpClient = body["allow_private_network"]?.GetValue<bool>() == false ? null : http,
                Timeout = TimeSpan.FromMilliseconds(body["timeout_ms"]?.GetValue<int>() ?? 10000)
            });
            return new();
        }
        var active = client ?? throw new InvalidOperationException("Client is not configured.");
        switch (command)
        {
            case "authorize":
                var login = await active.LoginAsync(new()
                {
                    Scope = body["scope"] is { } scope ? Scope.Parse(scope.GetValue<string>()) : null,
                    ExtraParameters = body["extra"]?.AsObject().ToDictionary(x => x.Key, x => x.Value!.GetValue<string>(), StringComparer.Ordinal)
                }, cancellationToken).ConfigureAwait(false);
                return new() { ["url"] = login.Url.AbsoluteUri };
            case "request":
                var method = new HttpMethod(body["method"]!.GetValue<string>());
                var url = new Uri(body["url"]!.GetValue<string>());
                HttpRequestMessage Create()
                {
                    var message = new HttpRequestMessage(method, url);
                    if (body["body"] is { } data) message.Content = new StringContent(data is JsonValue ? data.GetValue<string>() : data.ToJsonString());
                    return message;
                }
                using (var reply = await active.SendAsync(Create, cancellationToken).ConfigureAwait(false))
                {
                    await reply.Content.LoadIntoBufferAsync(1048576, cancellationToken).ConfigureAwait(false);
                    var text = await reply.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                    JsonNode? value;
                    try { value = JsonNode.Parse(text); }
                    catch (JsonException) { value = JsonValue.Create(text); }
                    var headers = new JsonObject();
                    foreach (var pair in reply.Headers.Concat(reply.Content.Headers)) headers[pair.Key.ToLowerInvariant()] = string.Join(", ", pair.Value);
                    return new() { ["status"] = (int)reply.StatusCode, ["body"] = value, ["headers"] = headers };
                }
            case "logout":
                await active.LogoutAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
                return new() { ["cleared"] = await refresh.GetAsync(cancellationToken).ConfigureAwait(false) is null };
            case "revoke":
                var hint = TokenTypeHint.Parse(body["token_type_hint"]!.GetValue<string>());
                var credential = hint == TokenTypeHint.RefreshToken ? await refresh.GetAsync(cancellationToken).ConfigureAwait(false) :
                    hint == TokenTypeHint.AccessToken ? (await tokens.GetAsync(cancellationToken).ConfigureAwait(false))?.AccessToken : null;
                await active.RevokeAsync(credential ?? throw new InvalidOperationException("No stored credential."), hint, cancellationToken).ConfigureAwait(false);
                return new();
            case "device_authorize":
                device = await active.StartDeviceAuthorizationAsync(body["scope"] is { } requestedScope ? Scope.Parse(requestedScope.GetValue<string>()) : null, cancellationToken).ConfigureAwait(false);
                var instructions = new JsonObject
                {
                    ["device_code"] = device.DeviceCode.Expose(),
                    ["user_code"] = device.UserCode.Expose(),
                    ["verification_uri"] = device.VerificationUri.OriginalString,
                    ["interval"] = device.Interval.TotalSeconds,
                    ["expires_in"] = device.ExpiresIn.TotalSeconds
                };
                if (device.VerificationUriComplete is { } link) instructions["verification_uri_complete"] = link.Expose();
                return instructions;
            case "device_poll":
            case "refresh":
            case "callback":
                var bundle = command == "device_poll" ? await active.PollDeviceCodeAsync(new Secret(body["device_code"]!.GetValue<string>()),
                    body["interval"] is { } wait ? TimeSpan.FromSeconds(wait.GetValue<int>()) : device?.Interval, device?.ExpiresAt, cancellationToken).ConfigureAwait(false) :
                    command == "refresh" ? await active.RefreshAsync(body["scope"] is { } requested ? Scope.Parse(requested.GetValue<string>()) : null, cancellationToken).ConfigureAwait(false) :
                    (await active.HandleAuthorizationCallbackAsync(new Uri(body["url"]!.GetValue<string>()), cancellationToken).ConfigureAwait(false)).Tokens;
                var response = new JsonObject { ["access_token"] = bundle.AccessToken.Expose(), ["token_type"] = bundle.TokenType.ToString() };
                if (await refresh.GetAsync(cancellationToken).ConfigureAwait(false) is { } rotated) response["refresh_token"] = rotated.Expose();
                if (bundle.AccessTokenExpiresAt is { } expiry) response["expires_at"] = expiry.ToUnixTimeSeconds();
                if (bundle.Scope is { } granted) response["scope"] = granted.ToString();
                if (bundle.IdToken is { } id) response["id_token"] = id.Expose();
                return response;
            default: throw new ArgumentException("Unknown client command.", nameof(command));
        }
    }
}
