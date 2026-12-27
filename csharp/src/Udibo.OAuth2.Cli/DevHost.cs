using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Udibo.OAuth2.AspNetCore;

namespace Udibo.OAuth2.Cli;

internal static partial class Program
{
    internal static async Task ServeAsync(DevConfig config, TimeProvider clock, TextWriter output, Action<Uri>? ready, CancellationToken ct)
    {
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        builder.WebHost.UseKestrelCore().ConfigureKestrel(server =>
        {
            server.AddServerHeader = false;
            server.Limits.MaxRequestBodySize = 65536;
            server.Listen(config.Address, config.Port);
        });
        builder.Services.AddRouting();
        builder.Logging.ClearProviders();
        var app = builder.Build();
        await using var lifetime = app.ConfigureAwait(false);
        var handler = new TaskCompletionSource<DevHost>(TaskCreationOptions.RunContinuationsAsynchronously);
        app.Run(async context =>
        {
            var host = await handler.Task.WaitAsync(context.RequestAborted).ConfigureAwait(false);
            await host.HandleAsync(context).ConfigureAwait(false);
        });
        await app.StartAsync(ct).ConfigureAwait(false);
        try
        {
            var bound = new Uri(app.Urls.Single());
            var actual = IPAddress.Parse(bound.Host.Trim('[', ']'));
            if (!actual.Equals(config.Address)) throw new CommandError("Unexpected listener address.");
            var local = IPAddress.IsLoopback(actual) ? bound : new UriBuilder(bound) { Host = "localhost" }.Uri;
            var issuer = config.Issuer ?? new Uri(local.GetLeftPart(UriPartial.Authority));
            var instance = new DevHost(config, clock, bound, issuer);
            handler.SetResult(instance);
            static string Ids(IEnumerable<string> values) => string.Join(", ", values.Select(id => JsonValue.Create(id)!.ToJsonString()));
            await output.WriteLineAsync($"""
                Udibo development identity provider
                Listening on {bound.GetLeftPart(UriPartial.Authority)}
                Issuer {issuer.OriginalString}
                Discovery {new Uri(local, "/.well-known/openid-configuration")}
                JWKS {new Uri(local, "/jwks")}
                Development only. Use test data only.
                ID token algorithms: {string.Join(", ", config.Keys.Algorithms)} (default {config.Keys.Algorithms[0]}, client option idTokenSignedResponseAlg)
                Signing keys: {(config.Pinned ? "configured" : "ephemeral")}
                Consent: {(config.Prompt ? "prompt" : "auto")}
                PKCE: {(config.PkceRequired ? "required" : "optional only for confidential OpenID Connect clients using a nonce")}
                Users: {Ids(config.Users.Keys)}
                Clients: {Ids(config.Clients.Keys)}
                Use IDP_ADMIN_TOKEN to configure the x-admin-token header for test administration.
                """).ConfigureAwait(false);
            ready?.Invoke(bound);
            await app.WaitForShutdownAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            handler.TrySetCanceled(ct);
            await app.StopAsync(CancellationToken.None).ConfigureAwait(false);
        }
    }

    private sealed class DevHost
    {
        private readonly DevConfig config;
        private readonly TimeProvider clock;
        private readonly Uri issuer;
        private readonly HashSet<string> hosts = new(StringComparer.OrdinalIgnoreCase);
        private DevState state;
        internal DevHost(DevConfig config, TimeProvider clock, Uri bound, Uri issuer)
        {
            this.config = config;
            this.clock = clock;
            this.issuer = issuer;
            state = new(config, clock, issuer);
            hosts.Add(issuer.Authority);
            hosts.Add(issuer.Host + ":" + issuer.Port.ToString(CultureInfo.InvariantCulture));
            hosts.Add(bound.Authority);
            var port = ":" + bound.Port.ToString(CultureInfo.InvariantCulture);
            hosts.Add(config.Host + port);
            if (IPAddress.IsLoopback(config.Address))
                foreach (var name in new[] { "localhost", "127.0.0.1", "[::1]" }) hosts.Add(name + port);
        }

        internal async Task HandleAsync(HttpContext context)
        {
            var request = context.Request;
            var response = context.Response;
            var headers = response.Headers;
            headers.CacheControl = "no-store";
            headers.XContentTypeOptions = "nosniff";
            headers["Referrer-Policy"] = "no-referrer";
            headers.XFrameOptions = "DENY";
            headers.ContentSecurityPolicy = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'";
            if (!hosts.Contains(request.Host.Value ?? "")) { response.StatusCode = 421; return; }
            if (request.ContentLength > 65536) { headers.Connection = "close"; response.StatusCode = 413; return; }
            var path = request.Path.Value!;
            if (path.StartsWith("/__admin/", StringComparison.Ordinal))
            {
                if (request.Headers.ContainsKey("Origin")) { response.StatusCode = 403; return; }
                if (!config.Admin.MatchesPresented(request.Headers["x-admin-token"].ToString())) { response.StatusCode = 401; return; }
                if (request.Method == "POST" && !string.Equals(request.GetTypedHeaders().ContentType?.MediaType.Value, "application/json", StringComparison.OrdinalIgnoreCase)) { response.StatusCode = 415; return; }
                if (path == "/__admin/reset")
                {
                    if (request.Method != "POST") { response.StatusCode = 405; return; }
                    Interlocked.Exchange(ref state, new(config, clock, issuer));
                    response.ContentType = "application/json"; await response.WriteAsync("""{"reset":true}""", context.RequestAborted).ConfigureAwait(false); return;
                }
            }
            if (path is "/.well-known/openid-configuration" or "/.well-known/oauth-authorization-server" or "/token" or "/revoke" or "/userinfo" or "/jwks")
            {
                headers.Vary = "Origin";
                var origin = request.Headers.Origin.ToString();
                var allowed = config.Origins.Contains(origin);
                if (allowed) headers.AccessControlAllowOrigin = origin;
                if (request.Method == "OPTIONS" && origin.Length > 0 && request.Headers.ContainsKey("Access-Control-Request-Method"))
                {
                    if (!allowed) { response.StatusCode = 403; return; }
                    headers.AccessControlAllowMethods = "GET, POST"; headers.AccessControlMaxAge = "600";
                    headers.AccessControlAllowHeaders = "Authorization, Content-Type";
                    response.StatusCode = 204; return;
                }
            }
            if (path is "/login" or "/consent" && request.Method == "POST" && request.Headers.TryGetValue("Origin", out var formOrigin) &&
                formOrigin.ToString() != issuer.GetLeftPart(UriPartial.Authority) && formOrigin.ToString() != request.Scheme + "://" + request.Host.Value)
            { response.StatusCode = 403; return; }
            var snapshot = Volatile.Read(ref state);
            try { await AuthorizationRouting.DispatchAsync(context, snapshot.HandleAsync).ConfigureAwait(false); }
            catch (BadHttpRequestException ex) when (!response.HasStarted) { response.StatusCode = ex.StatusCode; }
        }
    }
}
