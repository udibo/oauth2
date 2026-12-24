using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Udibo.OAuth2.AspNetCore;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class AuthorizationAdapter
{
    private sealed record Client(string Id) : IClient;
    private sealed record User(string Id) : IUser;

    [Fact]
    public async Task RegisterAndMapUnderPrefix()
    {
        var ct = TestContext.Current.CancellationToken;
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        builder.WebHost.UseKestrelCore().ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 0));
        builder.Services.AddRouting();
        builder.Logging.ClearProviders();
        var people = new MemoryUserService<User>();
        var clients = new MemoryClientService<Client, User>(people);
        clients.Register(new("web"));
        people.Register(new("person"), "alice", new("password"));
        var server = new AuthorizationServer<Client, User>(new()
        {
            Services = new()
            {
                Clients = clients,
                Tokens = new MemoryTokenStore<Client, User>(clients, people),
                Policy = new DefaultTokenPolicy<Client, User>(),
                Generator = new OpaqueTokenGenerator<Client, User>()
            },
            EndSessionAsync = (_, _) => Task.FromResult(new EndSessionResult
            {
                Headers = [new("Set-Cookie", "a=one"), new("Set-Cookie", "b=two"), new("Connection", "X-Internal"), new("X-Internal", "private")]
            })
        });
        var resolved = 0;
        builder.Services.AddUdiboOAuth2AuthorizationServer(server);
        builder.Services.AddTransient(_ => { resolved++; return server; });
        var app = builder.Build();
        await using var lifetime = app.ConfigureAwait(true);
        app.Use(async (HttpContext context, RequestDelegate next) =>
        {
            context.Response.Headers.Append("Set-Cookie", "before=three");
            await next(context).ConfigureAwait(true);
        });
        app.MapGroup("/accounts").MapUdiboOAuth2AuthorizationServer<Client, User>();
        await app.StartAsync(ct);
        Assert.Same(server, app.Services.GetRequiredService<AuthorizationServer<Client, User>>());
        using var transport = new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false };
        using var http = new HttpClient(transport, false) { BaseAddress = new Uri(app.Urls.Single()) };
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri("/accounts/end_session", UriKind.Relative))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { { "logout_hint", "hint" } })
        };
        request.Headers.TransferEncodingChunked = true;
        using var response = await http.SendAsync(request, ct);
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal(["before=three", "a=one", "b=two"], response.Headers.GetValues("Set-Cookie"));
        Assert.False(response.Headers.Contains("X-Internal"));
        resolved = 0;
        foreach (var host in new[] { "localhost.", "localhost.:8443" })
        {
            using var dotted = new HttpRequestMessage(HttpMethod.Get, new Uri("/accounts/end_session", UriKind.Relative));
            dotted.Headers.Host = host;
            using var refused = await http.SendAsync(dotted, ct);
            Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
            Assert.Contains("\"error\":\"invalid_request\"", await refused.Content.ReadAsStringAsync(ct), StringComparison.Ordinal);
        }
        Assert.Equal(0, resolved);
        await app.StopAsync(ct);
    }
}
