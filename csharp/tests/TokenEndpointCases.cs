using System.Net;
using System.Text.Json;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class TokenEndpointCases
{
    private static readonly Uri Endpoint = new("https://issuer.example/token");
    private static PendingTokens Parse(string json) => PendingTokens.Parse(JsonElement.Parse(json), DateTimeOffset.UnixEpoch);

    [Fact]
    public void JsonNumberAndCredentialBoundaries()
    {
        foreach (var json in new[]{
            "{}", """{"access_token":"a","error":null}""", """{"error":"invalid_grant","access_token":"a"}""",
            """{"access_token":false}""", """{"access_token":"[REDACTED]"}""",
            """{"access_token":"a","refresh_token":""}""", """{"access_token":"a","id_token":null}""",
            """{"access_token":"a","token_type":"other"}""", """{"access_token":"a","scope":"a  b"}"""})
            Assert.Throws<UpstreamOAuth2Exception>(() => Parse(json));
        foreach (var number in new[] { "null", "-1", "1.2", "1e-50", "1e50", "9007199254740991", "true" })
            Assert.Throws<UpstreamOAuth2Exception>(() => Parse("{\"access_token\":\"a\",\"expires_in\":" + number + "}"));
        var tokens = Parse("""{"access_token":"a","token_type":"dPoP","refresh_token":"rt","id_token":"unchecked","scope":"a b","expires_in":0.0}""");
        Assert.Equal(DateTimeOffset.UnixEpoch, tokens.Expiry);
        Assert.Equal(TokenScheme.DPoP, tokens.Scheme);
        Assert.Equal("a b", tokens.Scope?.ToString());
        Assert.DoesNotContain("unchecked", tokens.ToString(), StringComparison.Ordinal);
    }

    private sealed class Handler(bool alwaysChallenge) : HttpMessageHandler
    {
        internal List<(string? Auth, string Body, string? Proof)> Requests { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var proof = request.Headers.TryGetValues("DPoP", out var proofs) ? proofs.Single() : null;
            Requests.Add((request.Headers.Authorization?.ToString(), await request.Content!.ReadAsStringAsync(cancellationToken).ConfigureAwait(false), proof));
            if (proof != null && (Requests.Count == 1 || alwaysChallenge))
            {
                var challenge = new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = new StringContent("""{"error":"use_dpop_nonce"}""") };
                challenge.Headers.Add("DPoP-Nonce", "retry");
                return challenge;
            }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"access_token":"access"}""") };
        }
    }

    [Fact]
    public async Task FormAndBasicAuthenticationAsync()
    {
        using var handler = new Handler(false);
        using var client = new HttpClient(handler, false);
        var transport = new EndpointHttp(client, TimeProvider.System, null);
        TokenEndpointClient Make(Secret? secret, ClientAuthenticationMethod method) => new(transport, TimeProvider.System, Endpoint, "a b", secret, method, null);
        Assert.Throws<ArgumentException>(() => Make(new Secret(""), ClientAuthenticationMethod.ClientSecretPost));
        Assert.Throws<ArgumentException>(() => Make(null, ClientAuthenticationMethod.ClientSecretBasic));
        Assert.Throws<ArgumentException>(() => Make(new Secret("x"), ClientAuthenticationMethod.None));
        foreach (var method in new[] { ClientAuthenticationMethod.None, ClientAuthenticationMethod.ClientSecretPost, ClientAuthenticationMethod.ClientSecretBasic })
        {
            var endpoint = Make(method == ClientAuthenticationMethod.None ? null : new Secret("p&"), method);
            await endpoint.ExchangeAsync(new() { ["client_id"] = "wrong", ["client_secret"] = "wrong", ["grant_type"] = "g" }, TestContext.Current.CancellationToken);
        }
        Assert.Equal(["client_id=a+b", "grant_type=g"], handler.Requests[0].Body.Split('&').Order(StringComparer.Ordinal));
        Assert.Equal(["client_id=a+b", "client_secret=p%26", "grant_type=g"], handler.Requests[1].Body.Split('&').Order(StringComparer.Ordinal));
        Assert.Equal("grant_type=g", handler.Requests[2].Body);
        Assert.Equal("p&", BasicAuth.ParseOrNull(handler.Requests[2].Auth)?.Password.Expose());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FreshProofOnSingleRetryAsync(bool alwaysChallenge)
    {
        using var handler = new Handler(alwaysChallenge);
        using var client = new HttpClient(handler, false);
        using var key = DpopKey.Generate();
        var endpoint = new TokenEndpointClient(new(client, TimeProvider.System, null), TimeProvider.System, Endpoint, "id", null, ClientAuthenticationMethod.None, key);
        Task<PendingTokens> Exchange() => endpoint.ExchangeAsync(new(), TestContext.Current.CancellationToken);
        if (alwaysChallenge) await Assert.ThrowsAsync<UpstreamOAuth2Exception>(Exchange);
        else Assert.Equal("access", (await Exchange()).Access.Expose());
        Assert.Equal(2, handler.Requests.Count);
        Assert.NotEqual(handler.Requests[0].Proof, handler.Requests[1].Proof);
        var payload = System.Buffers.Text.Base64Url.DecodeFromChars(handler.Requests[1].Proof!.Split('.')[1]);
        Assert.Equal("retry", JsonElement.Parse(payload).GetProperty("nonce").GetString());
    }
}
