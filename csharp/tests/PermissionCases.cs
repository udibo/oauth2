using System.Net;
using System.Text;
using System.Text.Json;
using Xunit;
using YamlDotNet.RepresentationModel;

namespace Udibo.OAuth2.Tests;

public sealed class PermissionCases
{
    private static readonly Uri Endpoint = new("https://issuer.example/check");
    private sealed class Transport(JsonElement row) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal(Endpoint, request.RequestUri);
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal("Bearer credential", request.Headers.Authorization?.ToString());
            Assert.Equal("application/json", request.Content?.Headers.ContentType?.MediaType);
            var body = JsonElement.Parse(await request.Content!.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false));
            Assert.True(JsonElement.DeepEquals(row.GetProperty("permissions"), body.GetProperty("permissions")));
            if (row.GetProperty("resource").ValueKind == JsonValueKind.Null) Assert.False(body.TryGetProperty("resource", out _));
            else Assert.True(JsonElement.DeepEquals(row.GetProperty("resource"), body.GetProperty("resource")));
            return new(HttpStatusCode.OK) { Content = new StringContent(row.GetProperty("answer").GetRawText(), Encoding.UTF8, "application/json") };
        }
    }

    private sealed class Limited : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var response = new HttpResponseMessage(HttpStatusCode.TooManyRequests)
            {
                Content = new StringContent("""{"error":"rate_limited"}""", Encoding.UTF8, "application/json")
            };
            response.Headers.Add("Retry-After", "12");
            return Task.FromResult(response);
        }
    }

    [Fact]
    public async Task RetainsRefusal()
    {
        using var handler = new Limited();
        using var http = new HttpClient(handler, false);
        var checker = new PermissionChecker(new() { Endpoint = Endpoint, TrustedHttpClient = http });
        var error = await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() =>
            checker.CheckPermissionsAsync(new("credential"), ["read"], null, TestContext.Current.CancellationToken));
        Assert.Equal(429, error.UpstreamStatus);
        Assert.Equal("rate_limited", error.UpstreamCode);
        Assert.Equal(12, error.RetryAfterSeconds);
    }

    [Fact]
    public async Task Answers()
    {
        var ct = TestContext.Current.CancellationToken;
        var spec = new YamlStream();
        using var source = new StringReader(Encoding.UTF8.GetString(Replay.Load("spec", "check.yaml")));
        spec.Load(source);
        var rules = ((YamlSequenceNode)Assert.Single(spec.Documents).RootNode["rules"]).Children.Select(r => r["id"].ToString()).ToHashSet(StringComparer.Ordinal);
        var covered = new HashSet<string>(StringComparer.Ordinal);
        foreach (var row in JsonElement.Parse(Replay.Load("vectors", "check-answer.json")).GetProperty("cases").EnumerateArray())
        {
            covered.Add(row.GetProperty("rule").GetString()!);
            using var handler = new Transport(row);
            using var http = new HttpClient(handler, false);
            var checker = new PermissionChecker(new() { Endpoint = Endpoint, TrustedHttpClient = http });
            var names = row.GetProperty("permissions").EnumerateArray().Select(x => x.GetString()!).ToArray();
            static CheckResource? Resource(JsonElement value) => value.ValueKind == JsonValueKind.Null ? null :
                new(value.GetProperty("type").GetString()!, value.GetProperty("id").GetString()!);
            Task<CheckPermissionsResult> CheckAsync() => checker.CheckPermissionsAsync(new("credential"), names, Resource(row.GetProperty("resource")), ct);
            if (!row.GetProperty("accepted").GetBoolean())
            {
                var error = await Assert.ThrowsAsync<UpstreamOAuth2Exception>(CheckAsync);
                Assert.Equal(ErrorCode.ServerError, error.Code);
                continue;
            }
            var actual = await CheckAsync();
            var expected = row.GetProperty("result");
            Assert.Equal(expected.GetProperty("subject").GetString(), actual.Subject);
            Assert.Equal(Resource(expected.GetProperty("resource")), actual.Resource);
            var answers = expected.GetProperty("results").EnumerateObject().ToDictionary(x => x.Name, x => x.Value.GetBoolean(), StringComparer.Ordinal);
            Assert.Equal(answers.Count, actual.Results.Count);
            foreach (var answer in answers) Assert.Equal(answer.Value, actual.Allowed(answer.Key));
            Assert.False(actual.Allowed("unasked"));
        }
        Assert.True(rules.SetEquals(covered));
    }

    [Fact]
    public async Task Configuration()
    {
        var ct = TestContext.Current.CancellationToken;
        Assert.Throws<ArgumentException>(() => new PermissionChecker(new() { Endpoint = new("http://example.test") }));
        var checker = new PermissionChecker(new() { Endpoint = Endpoint });
        Assert.Throws<EncoderFallbackException>(() => new CheckResource("organization", "\ud800"));
        await Assert.ThrowsAsync<EncoderFallbackException>(() => checker.CheckPermissionsAsync(new("token"), ["\ud800"], cancellationToken: ct));
        await Assert.ThrowsAsync<ArgumentException>(() => checker.CheckPermissionsAsync(new(""), ["read"], cancellationToken: ct));
        await Assert.ThrowsAsync<ArgumentException>(() => checker.CheckPermissionsAsync(new("token"), [], cancellationToken: ct));
    }
}
