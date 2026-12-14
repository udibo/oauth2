using System.Net;
using Udibo.OAuth2;
using Udibo.OAuth2.Testing;

// Standalone examples run on loopback. CI starts a real server on an ephemeral port.
internal static class Smoke
{
    internal static async Task RunAsync(WebApplication app, string[] args, string path, FakeTenant? tenant = null, Secret? worker = null, HttpClient? browser = null)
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
                if (browser != null) await SignInAsync(http, browser, ct).ConfigureAwait(false);
                if (worker != null)
                {
                    await SignInAsync(http, null, ct).ConfigureAwait(false);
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

    private static async Task SignInAsync(HttpClient app, HttpClient? browser, CancellationToken ct)
    {
        // Model the public HTTPS origin while Kestrel listens on an ephemeral loopback port.
        var origin = new Uri("https://app.example");
        var cookies = new CookieContainer();
        async Task<HttpResponseMessage> VisitAsync(string path)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(path, UriKind.Relative));
            request.Headers.TryAddWithoutValidation("x-csrf", "1");
            var url = new Uri(origin, path);
            var cookie = cookies.GetCookieHeader(url);
            if (cookie.Length != 0) request.Headers.TryAddWithoutValidation("Cookie", cookie);
            var response = await app.SendAsync(request, ct).ConfigureAwait(false);
            if (response.Headers.TryGetValues("Set-Cookie", out var values))
                foreach (var value in values) cookies.SetCookies(url, value);
            return response;
        }

        async Task CheckSessionAsync(bool expected)
        {
            using var response = await VisitAsync("/auth/session").ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            var state = System.Text.Json.JsonElement.Parse(await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false));
            if (state.GetProperty("isAuthenticated").GetBoolean() != expected)
                throw new InvalidOperationException("Unexpected browser session state.");
        }

        await CheckSessionAsync(false).ConfigureAwait(false);
        if (browser == null)
        {
            var password = Secret.RandomToken();
            foreach (var action in new[] { "missing-header", "redacted", "signup", "login" })
            {
                var route = action == "login" ? "/account/login" : "/account/signup";
                using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(route, UriKind.Relative));
                request.Headers.Add("Origin", origin.GetLeftPart(UriPartial.Authority));
                if (action != "missing-header") request.Headers.Add("x-csrf", "1");
                request.Content = new FormUrlEncodedContent(new Dictionary<string, string>
                { ["email"] = "alex@example.org", ["password"] = action == "redacted" ? Secret.Placeholder : password.Expose() });
                using var reply = await app.SendAsync(request, ct).ConfigureAwait(false);
                if (action is "missing-header" or "redacted")
                {
                    if (reply.StatusCode != HttpStatusCode.BadRequest || reply.Headers.Contains("Set-Cookie"))
                        throw new InvalidOperationException("Expected a refusal without a session.");
                    continue;
                }
                reply.EnsureSuccessStatusCode();
                var ticket = reply.Headers.GetValues("Set-Cookie").Single();
                if (!ticket.StartsWith("__Host-local=", StringComparison.Ordinal))
                    throw new InvalidOperationException("Expected an issuer session.");
                cookies = new CookieContainer();
                cookies.SetCookies(origin, ticket);
                await CompleteLoginAsync().ConfigureAwait(false);
            }
        }
        else await CompleteLoginAsync().ConfigureAwait(false);

        async Task CompleteLoginAsync()
        {
            using var login = await VisitAsync("/auth/login").ConfigureAwait(false);
            if (login.StatusCode != HttpStatusCode.Found || login.Headers.Location is not { } destination)
                throw new InvalidOperationException($"Login returned {login.StatusCode}.");
            using var approval = browser == null
                ? await VisitAsync(destination.PathAndQuery).ConfigureAwait(false)
                : await browser.GetAsync(destination, ct).ConfigureAwait(false);
            if (approval.Headers.Location is not { } callback || callback.GetLeftPart(UriPartial.Path) != "https://app.example/auth/callback")
                throw new InvalidOperationException($"Provider returned {approval.StatusCode}.");
            using var result = await VisitAsync(callback.PathAndQuery).ConfigureAwait(false);
            if (result.StatusCode != HttpStatusCode.Found) throw new InvalidOperationException($"Callback returned {result.StatusCode}.");
            await CheckSessionAsync(true).ConfigureAwait(false);
        }
    }
}
