using System.Net;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Udibo.OAuth2.AspNetCore;
using Udibo.OAuth2.Identity;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed partial class SignInHooks
{
    [Fact]
    public async Task IdentityRoutesRespectRequestAndSessionBoundariesAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var tokens = new TokenFlowService(new MemoryTokenFlowStore(), clock);
        var users = new Dependencies();
        var service = new IdentityService<User>(new()
        {
            Clock = clock,
            Users = users,
            Passwords = new PasswordIdentityService(10),
            FailedSignInFloor = TimeSpan.Zero,
            Mail = new() { Tokens = tokens, SendAsync = (_, _) => Task.CompletedTask }
        });
        var options = new IdentityRouteOptions<User>
        {
            MaxBodyBytes = 256,
            AllowedOrigins = ["https://frontend.example"],
            SessionUserIdAsync = (request, _) => Task.FromResult(request.Headers.TryGetValues("Test-Session", out var values) ? values.Single() : null),
            OnAuthenticatedAsync = async (request, _, action, _) =>
            {
                if (request.Headers.Contains("Test-Fault")) throw new IOException();
                if (request.Headers.Contains("Test-Limit")) throw new IdentityException(IdentityErrorCode.RateLimited, TimeSpan.FromMilliseconds(1));
                var reply = new HttpResponseMessage(HttpStatusCode.OK);
                reply.Headers.Add("Test-Action", action.ToString());
                await Task.Yield();
                return reply;
            }
        };
        var routes = new IdentityRoutes<User>(service, options);
        Assert.Throws<ArgumentException>(() => new IdentityRoutes<User>(service, options with { AllowedOrigins = ["https://site.example/path"] }));
        using var disabled = new HttpRequestMessage(HttpMethod.Post, "https://site.example/signup");
        using var missing = await new IdentityRoutes<User>(service, new()).HandleAsync("/signup", disabled, ct);
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        builder.WebHost.UseKestrelCore().ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 0));
        builder.Logging.ClearProviders();
        builder.Services.AddRouting().AddUdiboOAuth2Identity(routes);
        var app = builder.Build();
        await using var lifetime = app.ConfigureAwait(false);
        app.MapGroup("/account").MapUdiboOAuth2Identity<User>();
        await app.StartAsync(ct);
        using var http = new HttpClient() { BaseAddress = new Uri(app.Urls.Single() + "/account/") };
        const string login = "identifier=abc&password=secure-password";
        async Task CheckAsync(string path, string body, int status, string? header = null, string? value = null, bool json = false)
        {
            using var message = new HttpRequestMessage(HttpMethod.Post, path) { Content = new StringContent(body, Encoding.UTF8, json ? "application/json" : "application/x-www-form-urlencoded") };
            if (header != null) message.Headers.Add(header, value);
            using var reply = await http.SendAsync(message, ct).ConfigureAwait(true);
            Assert.Equal(status, (int)reply.StatusCode);
            if (header == "Test-Limit") Assert.Equal("1", reply.Headers.GetValues("Retry-After").Single());
            if (status == 200 && path is "signup" or "signin") Assert.Equal(path == "signup" ? "SignUp" : "SignIn", reply.Headers.GetValues("Test-Action").Single());
        }
        using var get = await http.GetAsync(new Uri("signup", UriKind.Relative), ct);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, get.StatusCode);
        await CheckAsync("signup", login, 403, "Origin", "https://other.example");
        await CheckAsync("signup", login, 403, "Sec-Fetch-Site", "cross-site");
        await CheckAsync("signup", new string('x', 300), 413);
        await CheckAsync("signup", "password=1&password=2", 400);
        await CheckAsync("signup", "{}", 400, json: true);
        await CheckAsync("signup", "{\"password\":\"secure-password\"}", 200, "Origin", "https://frontend.example", true);
        await CheckAsync("signin", login, 200, "Origin", app.Urls.Single());
        await CheckAsync("signin", "identifier=abc&password=wrong", 401);
        await CheckAsync("signin", login, 429, "Test-Limit", "yes");
        await CheckAsync("signin", login, 500, "Test-Fault", "yes");
        await CheckAsync("password/reset-request", "email=mail@example.org", 200);
        await CheckAsync("password/reset", "token=bad&password=another-password", 400);
        var reset = await tokens.CreateAsync(TokenPurpose.PasswordReset, "abc", TimeSpan.FromMinutes(2), cancellationToken: ct);
        await CheckAsync("password/reset", "token=" + reset.Token.Expose() + "&password=another-password", 200);
        var verification = await tokens.CreateAsync(TokenPurpose.EmailVerification, "abc", TimeSpan.FromMinutes(1), cancellationToken: ct);
        string form = "token=" + verification.Token.Expose();
        await CheckAsync("email/verify", form, 401);
        await CheckAsync("email/verify", form, 403, "Test-Session", "other");
        await CheckAsync("email/verify", form, 200, "Test-Session", "abc");
        await CheckAsync("email/verify", form, 400);
        var expired = await tokens.CreateAsync(TokenPurpose.EmailVerification, "abc", TimeSpan.FromMinutes(1), cancellationToken: ct);
        clock.Advance(TimeSpan.FromMinutes(1));
        await CheckAsync("email/verify", "token=" + expired.Token.Expose(), 400);
    }
}
