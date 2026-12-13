using Udibo.OAuth2.AspNetCore;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http.Features;
using Udibo.OAuth2;
using Udibo.OAuth2.Testing;
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1001", Justification = "ApplicationStopped calls Reset to dispose all owned resources.")]
[System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA2000", Justification = "HttpClient owns the chain of handlers until Reset.")]
internal sealed class BffControl
{
    private readonly ManualClock clock = new(DateTimeOffset.FromUnixTimeSeconds(1767225600));
    private Bff? bff;
    private ServiceProvider? routeServices;
    private RequestDelegate? routes;
    private HttpClient? http;
    private EncryptedCookieSessionStore? sessions;
    private EncryptedCookieAuthRequestStorage? pending;
    private sealed class Restricted(Uri issuer, Uri? upstream) : DelegatingHandler(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false })
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var uri = request.RequestUri!;
            if (!uri.IsLoopback || uri.GetLeftPart(UriPartial.Authority) != issuer.GetLeftPart(UriPartial.Authority) && uri.GetLeftPart(UriPartial.Authority) != upstream?.GetLeftPart(UriPartial.Authority))
                throw new HttpRequestException("Unconfigured harness endpoint.");
            return base.SendAsync(request, cancellationToken);
        }
    }
    private void Reset()
    {
        routes = null;
        routeServices?.Dispose();
        routeServices = null;
        bff = null;
        sessions?.Dispose(); sessions = null;
        pending?.Dispose(); pending = null;
        http?.Dispose(); http = null;
        clock.Set(DateTimeOffset.FromUnixTimeSeconds(1767225600));
    }
    private static void Check(JsonObject body, params string[] allowed)
    {
        if (body.Any(x => x.Value == null || !allowed.Contains(x.Key, StringComparer.Ordinal))) throw new FormatException();
    }
    private void Configure(JsonObject body, string address)
    {
        Check(body, "origin", "issuer", "client_id", "client_secret", "scope", "default_return_to", "api_upstream", "api_prefix", "refresh_skew_seconds", "cookie", "csrf", "session_store", "resolve_user", "rp_initiated_logout", "backchannel_logout");
        var issuer = new Uri((string)body["issuer"]!, UriKind.Absolute);
        var upstream = body["api_upstream"] != null ? new Uri((string)body["api_upstream"]!, UriKind.Absolute) : null;
        if (!issuer.IsLoopback || upstream is { IsLoopback: false }) throw new FormatException();
        var cookie = body["cookie"]?.AsObject() ?? new();
        Check(cookie, "same_site", "secure");
        var csrf = body["csrf"]?.AsObject() ?? new();
        Check(csrf, "enabled");
        var receiver = body["backchannel_logout"]?.AsObject();
        BffBackchannelOptions? backchannel = null;
        if (receiver != null)
        {
            Check(receiver, "replay", "max_body_bytes");
            if ((bool?)receiver["replay"] == false) throw new FormatException();
            backchannel = new() { ReplayStore = new MemoryDpopReplayStore(clock) };
            if ((int?)receiver["max_body_bytes"] is int limit) backchannel = backchannel with { MaxBodyBytes = limit };
        }
        var resolver = body["resolve_user"]?.AsObject();
        if (resolver != null) { Check(resolver, "sub"); ArgumentException.ThrowIfNullOrEmpty((string?)resolver["sub"]); }
        var storage = (string?)body["session_store"] ?? "memory";
        if (storage is not ("cookie" or "memory")) throw new FormatException();
        var attributes = new BffCookieOptions { Secure = (bool?)cookie["secure"] ?? true, SameSite = (string?)cookie["same_site"] switch { null or "Lax" => BffSameSite.Lax, "Strict" => BffSameSite.Strict, "None" => BffSameSite.None, _ => throw new FormatException() } };
        var origin = new Uri((string?)body["origin"] ?? address, UriKind.Absolute);
        Reset();
        http = new(new Restricted(issuer, upstream)) { Timeout = Timeout.InfiniteTimeSpan };
        if (storage == "cookie")
        {
            Secret secret = new("only-for-interop-testing-bff-key-material");
            sessions = new(secret, origin.OriginalString, clock: clock);
            pending = new(secret, origin.OriginalString, attributes with { SameSite = BffSameSite.Lax }, clock);
        }
        BffProxyOptions? proxy = null;
        if (upstream != null)
        {
            proxy = new() { Upstream = upstream, TrustedHttpClient = http };
            if (body["api_prefix"] != null) proxy = proxy with { Prefix = (string)body["api_prefix"]! };
            if (body["refresh_skew_seconds"] != null) proxy = proxy with { RefreshSkew = TimeSpan.FromSeconds((int)body["refresh_skew_seconds"]!) };
        }
        else if (body["api_prefix"] != null || body["refresh_skew_seconds"] != null) throw new FormatException();
        bff = new(new()
        {
            Origin = origin,
            Proxy = proxy,
            Issuer = issuer,
            ClientId = (string)body["client_id"]!,
            ClientSecret = body["client_secret"] != null ? new((string)body["client_secret"]!) : null,
            Scope = body["scope"] != null ? Scope.Parse((string)body["scope"]!) : null,
            TrustedHttpClient = http,
            AllowInsecureEndpoints = true,
            Clock = clock,
            Cookie = attributes,
            RpInitiatedLogout = (bool?)body["rp_initiated_logout"] ?? false,
            BackchannelLogout = backchannel,
            CsrfEnabled = (bool?)csrf["enabled"] ?? true,
            DefaultReturnTo = (string?)body["default_return_to"] ?? "/",
            Sessions = (ISessionStore?)sessions ?? new MemorySessionStore(clock),
            CookiePending = pending,
            Pending = pending == null ? new MemoryAuthRequestStorage(clock, shared: true) : null,
            ResolveUserAsync = resolver == null ? null : (_, _, _) => Task.FromResult<JsonObject?>(resolver.DeepClone().AsObject())
        });
    }
    // Each seed can change the proxy mount and enable different endpoints. Build a
    // fresh routing table with the same public registration used by an application.
    private void ConfigureRoutes(WebApplication app)
    {
        routeServices?.Dispose();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IHostEnvironment>(app.Environment);
        services.AddSingleton(app.Services.GetRequiredService<System.Diagnostics.DiagnosticListener>());
        services.AddSingleton(app.Services.GetRequiredService<System.Diagnostics.DiagnosticSource>());
        services.AddMetrics();
        services.AddRouting();
        services.AddUdiboOAuth2Bff(bff!);
        routeServices = services.BuildServiceProvider();
        var pipeline = new ApplicationBuilder(routeServices);
        pipeline.UseRouting();
        pipeline.UseEndpoints(endpoints => endpoints.MapUdiboOAuth2Bff());
        routes = pipeline.Build();
    }

    internal void Map(WebApplication app, bool adapter = false)
    {
        app.Lifetime.ApplicationStopped.Register(Reset);
        app.MapGet("/__conformance/info", () => Results.Text("""{"language":"csharp","role":"bff"}""", "application/json"));
        app.MapPost("/__conformance/bff/reset", () => { Reset(); return Results.NoContent(); });
        app.MapPost("/__conformance/bff/configure", async (HttpContext context) =>
        {
            try
            {
                Configure(await BodyAsync(context).ConfigureAwait(false), app.Urls.Single());
                if (adapter)
                {
                    ConfigureRoutes(app);
                }
                return Results.NoContent();
            }
            catch (Exception e) when (e is JsonException or FormatException or ArgumentException or InvalidOperationException)
            {
                return Invalid();
            }
        });
        app.MapPost("/__conformance/clock", async (HttpContext context) =>
        {
            var body = await BodyAsync(context).ConfigureAwait(false);
            if (body.Count != 1) return Invalid();
            if (body["set"] != null) clock.Set(DateTimeOffset.FromUnixTimeSeconds((long)body["set"]!));
            else if ((long?)body["advance"] is > 0 and var advance) clock.Advance(TimeSpan.FromSeconds(advance));
            else return Invalid();
            return Results.Text(new JsonObject { ["now"] = clock.GetUtcNow().ToUnixTimeSeconds() }.ToJsonString(), "application/json");
        });
        app.MapFallback("/{**path}", async context =>
        {
            if (bff == null) { context.Response.StatusCode = 503; await context.Response.WriteAsync("""{"error":"not_seeded"}""", context.RequestAborted).ConfigureAwait(false); return; }
            if (adapter)
            {
                context.SetEndpoint(null);
                context.Request.RouteValues.Clear();
                await routes!(context).ConfigureAwait(false);
                return;
            }
            var incoming = context.Request;
            var raw = context.Features.Get<IHttpRequestFeature>()!.RawTarget;
            using var request = new HttpRequestMessage(HttpMethod.Parse(incoming.Method), new Uri(app.Urls.Single().TrimEnd('/') + raw));
            if (incoming.ContentLength != null || incoming.Headers.ContainsKey("Transfer-Encoding")) request.Content = new StreamContent(incoming.Body);
            foreach (var header in incoming.Headers)
                if (!request.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray())) request.Content?.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray());
            using var response = await bff.HandleAsync(request, context.RequestAborted).ConfigureAwait(false);
            context.Response.StatusCode = (int)response.StatusCode;
            foreach (var header in response.Headers.Concat(response.Content.Headers)) context.Response.Headers[header.Key] = header.Value.ToArray();
            await response.Content.CopyToAsync(context.Response.Body, context.RequestAborted).ConfigureAwait(false);
        });
    }
    private static IResult Invalid() => Results.Text("""{"error":"invalid_request","error_description":"Invalid BFF configuration."}""", "application/json", statusCode: 400);
    private static async Task<JsonObject> BodyAsync(HttpContext context) => (await JsonNode.ParseAsync(context.Request.Body, documentOptions: new() { AllowDuplicateProperties = false }, cancellationToken: context.RequestAborted).ConfigureAwait(false))?.AsObject() ?? throw new FormatException();
}
