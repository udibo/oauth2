using System.Net;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Udibo.OAuth2.AspNetCore;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class ResourceScheme
{
    private sealed record Client(string Id) : IClient;
    private sealed record User(string Id) : IUser;
    private sealed class Reader : ITokenReader<Client, User>
    {
        public Task<Token<Client, User>?> GetTokenAsync(string accessToken, CancellationToken cancellationToken = default)
        {
            if (accessToken == "broken") throw new InvalidOperationException("private failure");
            return Task.FromResult<Token<Client, User>?>(accessToken == "credential" ? new(new(accessToken), new("app"), new("alice"))
            {
                Scope = Scope.Parse("read"),
                Claims = JsonNode.Parse("""{"roles":["editor"],"permissions":["edit"],"sub":"mallory","scope":"admin"}""")!.AsObject()
            } : null);
        }
    }

    [Fact]
    public async Task AuthenticateAndChallengeThroughKestrelAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        builder.WebHost.UseKestrelCore().ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 0));
        builder.Services.AddRouting();
        builder.Logging.ClearProviders();
        builder.Services.AddAuthentication(ResourceAuthentication.Scheme).AddUdiboOAuth2ResourceServer(new ResourceServer<Client, User>(new Reader()));
        builder.Services.AddAuthorizationBuilder()
            .AddPolicy("edit", p => p.RequireScope(Scope.Parse("read")).RequireOAuth2Role("editor").RequirePermission("edit"))
            .AddPolicy("admin", p => p.RequireScope(Scope.Parse("admin")));
        var app = builder.Build();
        await using var lifetime = app.ConfigureAwait(true);
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapGet("/admin", () => "secret").RequireAuthorization("admin");
        app.MapGet("/", (HttpContext ctx) => ctx.User.Identity?.Name + " " + ctx.User.IsInRole("editor") + " " + ctx.User.FindFirst("client_id")?.Value).RequireAuthorization("edit");
        app.MapPost("/", async (HttpContext ctx) => await ctx.Response.WriteAsync((await ctx.Request.ReadFormAsync(ctx.RequestAborted).ConfigureAwait(false))["field"].ToString(), ctx.RequestAborted).ConfigureAwait(false)).RequireAuthorization("edit");
        await app.StartAsync(ct);
        using var http = new HttpClient { BaseAddress = new(app.Urls.Single()) };
        using var missing = await http.GetAsync(new Uri("/", UriKind.Relative), ct);
        Assert.Equal(HttpStatusCode.Unauthorized, missing.StatusCode);
        Assert.Equal("Bearer realm=\"Service\"", missing.Headers.WwwAuthenticate.ToString());
        using var form = new FormUrlEncodedContent(new Dictionary<string, string> { ["field"] = "retained", ["access_token"] = "credential" });
        using var posted = await http.PostAsync(new Uri("/", UriKind.Relative), form, ct);
        posted.EnsureSuccessStatusCode();
        Assert.Equal("retained", await posted.Content.ReadAsStringAsync(ct));
        http.DefaultRequestHeaders.Authorization = new("Bearer", "credential");
        Assert.Equal("alice True app", await http.GetStringAsync(new Uri("/", UriKind.Relative), ct));
        using var forbidden = await http.GetAsync(new Uri("/admin", UriKind.Relative), ct);
        Assert.Equal(HttpStatusCode.Forbidden, forbidden.StatusCode);
        Assert.Contains("scope=\"admin\"", forbidden.Headers.WwwAuthenticate.ToString(), StringComparison.Ordinal);
        using (var dotted = new HttpRequestMessage(HttpMethod.Get, new Uri("/", UriKind.Relative)))
        {
            dotted.Headers.Host = "localhost.";
            using var refused = await http.SendAsync(dotted, ct);
            Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
            Assert.Contains("invalid_request", await refused.Content.ReadAsStringAsync(ct), StringComparison.Ordinal);
        }
        http.DefaultRequestHeaders.Authorization = new("Bearer", "unknown");
        using var invalid = await http.GetAsync(new Uri("/", UriKind.Relative), ct);
        Assert.Contains("invalid_token", invalid.Headers.WwwAuthenticate.ToString(), StringComparison.Ordinal);
        http.DefaultRequestHeaders.Authorization = new("Bearer", "broken");
        using var broken = await http.GetAsync(new Uri("/", UriKind.Relative), ct);
        Assert.Equal(HttpStatusCode.InternalServerError, broken.StatusCode);
        Assert.DoesNotContain("private failure", await broken.Content.ReadAsStringAsync(ct), StringComparison.Ordinal);
        await app.StopAsync(ct);
    }
}
