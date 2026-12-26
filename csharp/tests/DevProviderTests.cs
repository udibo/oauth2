using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using Xunit;
using static Udibo.OAuth2.Cli.Program;

namespace Udibo.OAuth2.Tests;

public sealed class DevProviderTests
{
    private const string Admin = "fixture-admin-secret";
    private static string? Env(string name) => name == "IDP_ADMIN_TOKEN" ? Admin : null;
    [Fact]
    public async Task OptionsAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        Assert.Equal(0, await RunAsync(["idp", "dev", "--help"], TextWriter.Null, TextWriter.Null, TimeProvider.System, ct).ConfigureAwait(true));
        foreach (string[] args in new string[][] { ["--hostname", "0.0.0.0"], ["--port=70000"], ["--admin-token", "short"], ["--port"], ["--port=-1"], ["--issuer", "https://name@example.org"], ["--unknown"] })
            Assert.Equal(1, await RunAsync(["idp", "dev", .. args], TextWriter.Null, TextWriter.Null, TimeProvider.System, ct).ConfigureAwait(true));
        var key = SigningKey.Generate(SigningAlgorithm.ES256).ExportPrivate();
        var config = await LoadAsync(["--hostname", "0.0.0.0", "--unsafe-remote-access"], name => name == "IDP_SIGNING_KEY" ? key.Expose() : null, ct).ConfigureAwait(true);
        Assert.Equal(IPAddress.Any, config.Address);
        var oidf = await LoadAsync(["--config", Path.GetFullPath("../../../../../conformance/oidf/idp.json", AppContext.BaseDirectory), "--hostname=127.0.0.1"], Env, ct).ConfigureAwait(true);
        Assert.Equal("https://idp", oidf.Issuer!.OriginalString);
    }
    [Fact]
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA2000", Justification = "Send transfers each body to its using request and the handler to the using client.")]
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA2025", Justification = "The finally block joins the server before disposing the writer.")]
    public async Task ListenerAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        using var output = new StringWriter(CultureInfo.InvariantCulture);
        var ready = new TaskCompletionSource<Uri>(TaskCreationOptions.RunContinuationsAsynchronously);
        var file = Path.GetTempFileName();
        DevConfig config;
        try
        {
            await File.WriteAllTextAsync(file, """{"consent":"prompt","corsOrigins":["https://app.example"]}""", ct).ConfigureAwait(true);
            config = await LoadAsync(["--port", "0", "--config", file], Env, ct).ConfigureAwait(true);
        }
        finally { File.Delete(file); }
        var server = ServeAsync(config, TimeProvider.System, output, ready.SetResult, stop.Token);
        try
        {
            await (await Task.WhenAny(server, ready.Task).ConfigureAwait(true)).ConfigureAwait(true);
            using var http = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false }) { BaseAddress = await ready.Task.ConfigureAwait(true) };
            Assert.Contains("ID token algorithms: ES256, RS256 (default ES256, client option idTokenSignedResponseAlg)", output.ToString(), StringComparison.Ordinal);
            Assert.DoesNotContain(Admin, output.ToString(), StringComparison.Ordinal);
            async Task<string> Send(string path, int expected = 200, HttpContent? content = null, HttpMethod? method = null, string? origin = null, string? host = null)
            {
                if (content is StringContent && path.StartsWith("/__admin/", StringComparison.Ordinal)) content.Headers.ContentType = new("application/json");
                using var request = new HttpRequestMessage(method ?? (content == null ? HttpMethod.Get : HttpMethod.Post), path) { Content = content };
                if (method == HttpMethod.Options) request.Headers.Add("Access-Control-Request-Method", "POST");
                if (origin != null) request.Headers.Add("Origin", origin);
                request.Headers.Host = host;
                using var response = await http.SendAsync(request, ct).ConfigureAwait(true);
                var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(true);
                Assert.True(expected == (int)response.StatusCode, $"{path.Split('?')[0]} expected {expected} got {response.StatusCode}");
                return response.Headers.Location?.OriginalString ?? text;
            }
            await Send("/").ConfigureAwait(true);
            await Send("/", 421, host: "bad.example").ConfigureAwait(true);
            await Send("/unknown", 404).ConfigureAwait(true);
            await Send("/__admin/state", 401).ConfigureAwait(true);
            await Send("/token", 403, method: HttpMethod.Options, origin: "https://other.example").ConfigureAwait(true);
            await Send("/token", 204, method: HttpMethod.Options, origin: "https://app.example").ConfigureAwait(true);
            await Send("/.well-known/openid-configuration").ConfigureAwait(true);
            await Send("/.well-known/oauth-authorization-server").ConfigureAwait(true);
            await Send("/jwks").ConfigureAwait(true);
            await Send("/token", 405).ConfigureAwait(true);
            await Send("/revoke", 405).ConfigureAwait(true);
            await Send("/introspect", 405).ConfigureAwait(true);
            await Send("/userinfo", 401).ConfigureAwait(true);
            await Send("/login").ConfigureAwait(true);
            await Send("/login", 413, new StringContent(new string('a', 65537))).ConfigureAwait(true);
            await Send("/login", 403, new FormUrlEncodedContent([]), origin: "https://app.example").ConfigureAwait(true);
            await Send("/consent", 405).ConfigureAwait(true);
            await Send("/login", 400, new StringContent("invalid")).ConfigureAwait(true);
            await Send("/login", 403, new FormUrlEncodedContent([])).ConfigureAwait(true);
            var start = "/authorize?client_id=dev-client&response_type=code&scope=openid%20email&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&state=state&code_challenge_method=S256&code_challenge=" + Pkce.Challenge(Pkce.GenerateVerifier());
            static FormUrlEncodedContent Form(string html, string key, string value)
            {
                string Value(string field) => WebUtility.HtmlDecode(html.Split("name=\"" + field + "\" value=\"", StringSplitOptions.None)[1].Split('"')[0]);
                return new(new Dictionary<string, string> { ["form_token"] = Value("form_token"), ["return_to"] = Value("return_to"), ["username"] = "alice@example.com", [key] = value });
            }
            var page = await Send(start).ConfigureAwait(true);
            var retry = await Send("/login", 401, Form(page, "password", "wrong")).ConfigureAwait(true);
            await Send("/login", 403, Form(page, "password", "password")).ConfigureAwait(true);
            var next = await Send("/login", 303, Form(retry, "password", "password")).ConfigureAwait(true);
            var consent = await Send(next).ConfigureAwait(true);
            var resume = await Send("/consent", 303, Form(consent, "decision", "approve")).ConfigureAwait(true);
            Assert.Contains("code=", await Send(resume, 302).ConfigureAwait(true), StringComparison.Ordinal);
            await Send("/logout").ConfigureAwait(true);
            await Send("/end_session?post_logout_redirect_uri=https://other.example", 400).ConfigureAwait(true);
            await Send("/end_session", 303, new FormUrlEncodedContent(new Dictionary<string, string> { ["client_id"] = "dev-client", ["post_logout_redirect_uri"] = "http://localhost:3000/callback" })).ConfigureAwait(true);
            http.DefaultRequestHeaders.Add("x-admin-token", Admin);
            await Send("/__admin/state", 403, origin: "https://app.example").ConfigureAwait(true);
            await Send("/__admin/reset", 415, new FormUrlEncodedContent([])).ConfigureAwait(true);
            await Send("/__admin/tokens", 405).ConfigureAwait(true);
            await Send("/__admin/reset", 405).ConfigureAwait(true);
            await Send("/__admin/session", 400, new StringContent("{")).ConfigureAwait(true);
            await Send("/__admin/session", 400, new StringContent("{}")).ConfigureAwait(true);
            await Send("/__admin/session", 200, new StringContent("""{"username":"alice@example.com"}""")).ConfigureAwait(true);
            var snapshot = await Send("/__admin/state").ConfigureAwait(true);
            Assert.DoesNotContain("dev-secret", snapshot, StringComparison.Ordinal);
            Assert.Equal(1, JsonNode.Parse(snapshot)!["sessions"]!.GetValue<int>());
            await Send("/__admin/tokens", 400, new StringContent("""{"userId":"user-alice"}""")).ConfigureAwait(true);
            var issued = await Send("/__admin/tokens", 200, new StringContent("""{"userId":"user-alice","clientId":"dev-client"}""")).ConfigureAwait(true);
            Assert.NotNull(JsonNode.Parse(issued)!["id_token"]);
            await Send("/__admin/reset", 200, new StringContent("")).ConfigureAwait(true);
            Assert.Equal(0, JsonNode.Parse(await Send("/__admin/state").ConfigureAwait(true))!["sessions"]!.GetValue<int>());
        }
        finally { await stop.CancelAsync().ConfigureAwait(true); await server.ConfigureAwait(true); }
    }
}
