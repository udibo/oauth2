using System.Net;
using System.Text.Json;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class EndpointHttpCases
{
    private static readonly Uri Issuer = new("https://issuer.example/tenant");
    private sealed class Handler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => send(request, cancellationToken);
    }
    private static HttpResponseMessage Body(string json, HttpStatusCode status = HttpStatusCode.OK) => new(status) { Content = new StringContent(json) };
    private static HttpResponseMessage Redirect(string url) => new(HttpStatusCode.Redirect) { Headers = { Location = new Uri(url, UriKind.RelativeOrAbsolute) } };
    private static HttpRequestMessage Request(Uri url) => new(HttpMethod.Get, url);

    [Fact]
    public async Task ExpiredDeadlineIsAnUpstreamFailureAsync()
    {
        using var handler = new Handler(async (_, token) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, token).ConfigureAwait(false);
            return Body("{}");
        });
        using var http = new HttpClient(handler, false);
        var endpoint = new EndpointHttp(http, TimeProvider.System, TimeSpan.FromMilliseconds(25));
        var error = await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => endpoint.JsonAsync(Request, Issuer, false, ProtocolDefaults.MaxResponseBytes, TestContext.Current.CancellationToken));
        Assert.Equal(ErrorCode.TemporarilyUnavailable, error.Code);
    }

    [Fact]
    public async Task RedirectAndFallbackWithInjectedHandlerAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var urls = new List<string>();
        using var handler = new Handler((request, _) =>
        {
            var path = request.RequestUri!.AbsolutePath;
            urls.Add(path);
            return Task.FromResult(path switch
            {
                "/tenant/.well-known/oauth-authorization-server" => Body("""{"issuer":"https://other.example"}"""),
                "/tenant/.well-known/openid-configuration" => Redirect("/metadata"),
                "/metadata" => Body(new string(' ', 70000) + """{"issuer":"https://issuer.example/tenant/","token_endpoint":"https://issuer.example/token","authorization_endpoint":"https://issuer.example/login","userinfo_endpoint":null,"revocation_endpoint":""}"""),
                _ => throw new InvalidOperationException()
            });
        });
        using var http = new HttpClient(handler, false);
        var discovery = new IssuerDiscovery(Issuer, http);
        var endpoints = await discovery.GetEndpointsAsync(ct);
        endpoints.Validate(false);
        Assert.Equal("/token", endpoints.Token!.AbsolutePath);
        Assert.Equal("/login", endpoints.Authorization!.AbsolutePath);
        Assert.Null(endpoints.UserInfo);
        Assert.Null(endpoints.Revocation);
        Assert.Null(endpoints.DeviceAuthorization);
        Assert.Null(endpoints.Introspection);
        Assert.Null(endpoints.Jwks);
        Assert.Null(endpoints.EndSession);
        await discovery.DiscoverAsync(ct);
        Assert.Equal(3, urls.Count);
    }

    [Fact]
    public async Task SharedCacheDoesNotOverrideEndpointPolicyAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var cache = new MemoryDiscoveryCache();
        using var handler = new Handler((_, _) => Task.FromResult(Body("""{"issuer":"https://issuer.example/tenant","token_endpoint":"http://remote.example/token"}""")));
        using var http = new HttpClient(handler, false);
        var trusted = new IssuerDiscovery(Issuer, http, cache, allowInsecureEndpoints: true);
        await trusted.DiscoverAsync(ct);
        var strict = new IssuerDiscovery(Issuer, http, cache);
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => strict.DiscoverAsync(ct));
        Assert.Throws<ArgumentException>(() => new IssuerDiscovery(new("http://remote.example")));
        Assert.Throws<ArgumentException>(() => new IssuerDiscovery(new("https://example.org/?x=1")));
        Assert.Throws<ArgumentOutOfRangeException>(() => new IssuerDiscovery(Issuer, http, timeout: TimeSpan.Zero));
        Assert.Throws<ArgumentException>(() => new AuthorizationServerEndpoints { Token = new("http://remote.example/token") }.Validate(false));
        Assert.Throws<UpstreamOAuth2Exception>(() => AuthorizationServerEndpoints.Read(JsonElement.Parse("""{"token_endpoint":false}"""), false));
        new AuthorizationServerEndpoints { Token = new("http://test.localhost/token") }.Validate(false);
    }

    [Fact]
    public async Task BoundedReadsAndRedirectRefusalsAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var replies = new Queue<Func<HttpResponseMessage>>([
            ()=>Redirect("https://other.example/"),
            ()=>Redirect("/forbidden"),
            ()=>Body(new string(' ',ProtocolDefaults.MaxResponseBytes+1)),
            ()=>Body("""{"unused":"\uD800"}"""),
            ()=>Body("""{"unused":9007199254740992}"""),
            ()=>Body("[]"),
            ()=>Body("""{"name":"a","name":"b"}"""),
            ()=>Body("""{"error":"invalid_grant","error_description":"upstream\ntext","error_uri":"help"}""",HttpStatusCode.BadRequest),
            ()=>Body("{}",HttpStatusCode.InternalServerError),
            ()=>Body("""{"error":"bad\ncode"}""",HttpStatusCode.BadRequest),
            ()=>throw new HttpRequestException()
        ]);
        using var handler = new Handler((_, _) => Task.FromResult(replies.Dequeue()()));
        using var http = new HttpClient(handler, false);
        var endpoint = new EndpointHttp(http, TimeProvider.System, null);
        async Task<UpstreamOAuth2Exception> RefusalAsync(bool redirect = false) => await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => endpoint.JsonAsync(Request, Issuer, redirect, ProtocolDefaults.MaxResponseBytes, ct)).ConfigureAwait(false);
        await RefusalAsync(true);
        for (int i = 0; i < 6; i++) await RefusalAsync();
        var error = await RefusalAsync();
        Assert.Equal(ErrorCode.InvalidGrant, error.Code);
        Assert.Equal("upstream text", error.Message);
        Assert.Equal("help", error.ErrorUri);
        Assert.Equal(ErrorCode.ServerError, (await RefusalAsync()).Code);
        Assert.Equal(ErrorCode.ServerError, (await RefusalAsync()).Code);
        Assert.Equal(ErrorCode.TemporarilyUnavailable, (await RefusalAsync()).Code);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => endpoint.JsonAsync(Request, Issuer, false, ProtocolDefaults.MaxResponseBytes, new(true)));
    }
}
