using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Udibo.OAuth2.AspNetCore;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class BffAdapter
{
    [Fact]
    public async Task MapBrowserEndpoints()
    {
        var ct = TestContext.Current.CancellationToken;
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        builder.WebHost.UseKestrelCore().ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 0));
        builder.Services.AddRouting();
        builder.Logging.ClearProviders();
        var backend = new Bff(new()
        {
            Origin = new("https://app.example"),
            Issuer = new("https://issuer.example"),
            ClientId = "browser",
            Sessions = new MemorySessionStore(),
            Pending = new MemoryAuthRequestStorage(shared: true),
            Paths = new() { Session = "/account/current" },
            Proxy = new() { Upstream = new("https://api.example") },
            BackchannelLogout = new() { ReplayStore = new MemoryDpopReplayStore() }
        });
        builder.Services.AddUdiboOAuth2Bff(backend);
        var app = builder.Build();
        await using var lifetime = app.ConfigureAwait(true);
        app.MapUdiboOAuth2Bff();
        await app.StartAsync(ct);
        Assert.Same(backend, app.Services.GetRequiredService<Bff>());
        using var transport = new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false };
        using var http = new HttpClient(transport, false) { BaseAddress = new Uri(app.Urls.Single()) };
        using var session = await http.GetAsync(new Uri("/account/current", UriKind.Relative), ct);
        Assert.Equal(HttpStatusCode.OK, session.StatusCode);
        using var api = await http.GetAsync(new Uri("/api/items", UriKind.Relative), ct);
        Assert.Equal(HttpStatusCode.Unauthorized, api.StatusCode);
        foreach (var path in new[] { "/account/current", "/auth/callback?error=x", "/api/items" })
        {
            using var dotted = new HttpRequestMessage(HttpMethod.Get, new Uri(path, UriKind.Relative));
            dotted.Headers.Host = "app.example.";
            using var refused = await http.SendAsync(dotted, ct);
            Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
            Assert.Contains("request host ends in a dot", await refused.Content.ReadAsStringAsync(ct), StringComparison.Ordinal);
        }
        var context = new DefaultHttpContext();
        await backend.HandleBffAsync(context, ct);
        Assert.Equal(400, context.Response.StatusCode);
        var raw = new DefaultHttpContext();
        raw.Request.Method = "GET";
        raw.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpRequestFeature>()!.RawTarget = "/api/../account/current";
        raw.Request.ContentType = "application/json";
        await backend.HandleBffAsync(raw, ct);
        Assert.Equal(400, raw.Response.StatusCode);
        await app.StopAsync(ct);
    }
}
