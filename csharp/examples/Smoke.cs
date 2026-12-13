using System.Net;
using Udibo.OAuth2;
using Udibo.OAuth2.Testing;

// Standalone examples run on loopback. CI starts a real server on an ephemeral port.
internal static class Smoke
{
    internal static async Task RunAsync(WebApplication app, string[] args, string path, FakeTenant? tenant = null, Secret? worker = null)
    {
        if (!args.Contains("--smoke", StringComparer.Ordinal))
        {
            await app.RunAsync().ConfigureAwait(false);
            return;
        }
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var ct = deadline.Token;
        app.Urls.Clear();
        app.Urls.Add("http://127.0.0.1:0");
        await app.StartAsync(ct).ConfigureAwait(false);
        try
        {
            using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { BaseAddress = new(app.Urls.Single()) };
            var target = new Uri(path, UriKind.Relative);
            using var first = await http.GetAsync(target, ct).ConfigureAwait(false);
            if (tenant == null)
            {
                first.EnsureSuccessStatusCode();
                if (worker != null)
                {
                    using var form = new FormUrlEncodedContent(new Dictionary<string, string> { ["grant_type"] = "client_credentials" });
                    http.DefaultRequestHeaders.Authorization = System.Net.Http.Headers.AuthenticationHeaderValue.Parse(new BasicAuth("worker", worker).Encode().Expose());
                    using var issued = await http.PostAsync(new Uri("/token", UriKind.Relative), form, ct).ConfigureAwait(false);
                    issued.EnsureSuccessStatusCode();
                    var data = System.Text.Json.JsonElement.Parse(await issued.Content.ReadAsStringAsync(ct).ConfigureAwait(false));
                    http.DefaultRequestHeaders.Authorization = new("Bearer", data.GetProperty("access_token").GetString());
                    using var jobs = await http.GetAsync(new Uri("/jobs", UriKind.Relative), ct).ConfigureAwait(false);
                    jobs.EnsureSuccessStatusCode();
                }
                return;
            }
            if (first.StatusCode != HttpStatusCode.Unauthorized) throw new InvalidOperationException("Expected a challenge.");
            var user = tenant.AddUser(["posts:read"]);
            var client = tenant.RegisterClient(new()
            {
                Id = "blog-client",
                Secret = Pkce.GenerateVerifier(),
                Audience = "blog",
                AccessTokenFormat = AccessTokenFormat.Jwt,
                RedirectUris = [new("https://app.example/cb")]
            });
            foreach (var scope in new[] { "openid", "posts:read" })
            {
                var access = await tenant.IssueAccessTokenAsync(client.Id, user, scope: Scope.Parse(scope), cancellationToken: ct).ConfigureAwait(false);
                http.DefaultRequestHeaders.Authorization = new("Bearer", access.Expose());
                using var result = await http.GetAsync(target, ct).ConfigureAwait(false);
                if (result.StatusCode != (scope == "openid" ? HttpStatusCode.Forbidden : HttpStatusCode.OK))
                    throw new InvalidOperationException($"Unexpected result for {scope} ({result.StatusCode}).");
            }
        }
        finally { await app.StopAsync(CancellationToken.None).ConfigureAwait(false); }
    }
}
