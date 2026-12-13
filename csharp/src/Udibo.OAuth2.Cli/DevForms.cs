using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Udibo.OAuth2.Cli;

internal static partial class Program
{
    private sealed partial class DevState
    {
        private const string Cookie = "dev_idp_session";
        private sealed record Session(DevUser User, DateTimeOffset Time, string? Target);
        private sealed record Form(string Path, string Target, string? Session, DateTimeOffset Time);
        private readonly Lock gate = new();
        private readonly Dictionary<string, Session> sessions = new(StringComparer.Ordinal);
        private readonly Dictionary<string, Form> forms = new(StringComparer.Ordinal);
        private readonly Dictionary<string, (string Path, bool Approved)> decisions = new(StringComparer.Ordinal);
        private static readonly HttpRequestOptionsKey<DevUser> AdminUser = new("admin-user");
        private static string Digest(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
        private static string? SessionId(HttpRequestMessage request)
        {
            if (!request.Headers.TryGetValues("Cookie", out var headers)) return null;
            var values = headers.SelectMany(v => v.Split(';')).Select(v => v.Trim()).Where(v => v.StartsWith(Cookie + "=", StringComparison.Ordinal)).Take(2).ToArray();
            return values.Length == 1 ? Digest(values[0][(Cookie.Length + 1)..]) : null;
        }
        private static string CookieHeader(string value) => Cookie + "=" + value + "; Path=/; HttpOnly; SameSite=Lax" + (value.Length == 0 ? "; Max-Age=0" : "");
        private Secret NewSession(DevUser user, string? target)
        {
            var token = Pkce.GenerateVerifier();
            lock (gate)
            {
                if (sessions.Count >= 10000) throw new InvalidOperationException();
                sessions.Add(Digest(token.Expose()), new(user, clock.GetUtcNow(), target));
            }
            return token;
        }
        private EndSessionResult End(HttpRequestMessage request)
        {
            if (SessionId(request) is { } key) lock (gate) { sessions.Remove(key); decisions.Remove(key); }
            return new() { Headers = [new("Set-Cookie", CookieHeader(""))] };
        }

        private async Task<HttpResponseMessage> LogoutAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.Method == HttpMethod.Post && request.Content != null)
                await request.Content.LoadIntoBufferAsync(65536, ct).ConfigureAwait(false);
            var response = await server.HandleEndSessionRequestAsync(request, ct).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.Found) response.StatusCode = HttpStatusCode.SeeOther;
            if (response.StatusCode != HttpStatusCode.NoContent) return response;
            using (response)
            {
                var data = request.Method == HttpMethod.Post && request.Content != null
                    ? await request.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false)
                    : Encoding.UTF8.GetBytes(request.RequestUri!.Query.TrimStart('?'));
                var invalid = ProtocolText.DecodeForm(data).Any(pair => pair.Key == "post_logout_redirect_uri" && pair.Value.Length > 0);
                var page = invalid
                    ? Html("<h1>Invalid logout request</h1><p>The session ended. Use a registered logout redirect URI.</p>", HttpStatusCode.BadRequest)
                    : Html("<h1>Signed out</h1><p>The session ended.</p>");
                foreach (var header in response.Headers) page.Headers.TryAddWithoutValidation(header.Key, header.Value);
                return page;
            }
        }

        private static HttpResponseMessage Html(string body, HttpStatusCode status = HttpStatusCode.OK) => new(status) { Content = new StringContent("<!doctype html><html lang=en><meta charset=utf-8><title>Development sign-in</title><main>" + body + "</main></html>", Encoding.UTF8, "text/html") };
        private HttpResponseMessage Page(string target, string? session = null, string? client = null, Scope? scope = null, HttpStatusCode status = HttpStatusCode.OK)
        {
            var path = session == null ? "/login" : "/consent";
            var token = Pkce.GenerateVerifier();
            lock (gate)
            {
                var now = clock.GetUtcNow();
                if (forms.Count >= 1000) forms.Remove(forms.MinBy(pair => pair.Value.Time).Key);
                forms.Add(Digest(token.Expose()), new(path, target, session, now));
            }
            var content = "<form method=post action=\"" + path + "\"><input type=hidden name=\"form_token\" value=\"" + token.Expose() + "\"><input type=hidden name=\"return_to\" value=\"" + WebUtility.HtmlEncode(target) + "\">";
            if (session == null)
            {
                if (status == HttpStatusCode.Unauthorized) content += "<p>Invalid username or password.</p>";
                content += "<h1>Sign in</h1><label>Username <input id=username name=username autocomplete=username></label><label>Password <input id=password type=password name=password autocomplete=current-password></label><button id=sign-in>Sign in</button>";
                if (IPAddress.IsLoopback(config.Address)) foreach (var person in config.Users.Values)
                {
                    var name = WebUtility.HtmlEncode(person.Username);
                    content += "<button name=as value=\"" + name + "\">Sign in as " + name + "</button>";
                }
            }
            else content += "<h1>Allow " + WebUtility.HtmlEncode(client) + "?</h1><p>" + WebUtility.HtmlEncode(scope?.ToString()) + "</p><button id=approve name=decision value=approve>Approve</button><button id=deny name=decision value=deny>Deny</button>";
            return Html(content + "</form>", status);
        }

        [System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA2000", Justification = "The caller owns the response transferred to LoginResult.")]
        private Task<LoginResult<DevUser>?> LoginAsync(HttpRequestMessage request, AuthorizeAuthenticationRequest<DevClient> details, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            if (request.Options.TryGetValue(AdminUser, out var admin)) return Task.FromResult<LoginResult<DevUser>?>(new(admin) { Reauthenticated = true, AuthorizedScope = details.RequestedScope, AuthenticationContext = new() { AuthTime = clock.GetUtcNow() } });
            var target = request.RequestUri!.PathAndQuery;
            lock (gate)
            {
                if (SessionId(request) is { } key && sessions.TryGetValue(key, out var current))
                {
                    var context = new AuthenticationContext { AuthTime = current.Time };
                    var fresh = current.Target == target && clock.GetUtcNow() - current.Time <= TimeSpan.FromMinutes(10);
                    if (details.IsSatisfiedBy(context, fresh, clock)) return Task.FromResult<LoginResult<DevUser>?>(new(current.User) { Reauthenticated = fresh, AuthenticationContext = context });
                }
            }
            return Task.FromResult<LoginResult<DevUser>?>(new(Page(target)));
        }
        private ConsentResult Consent(HttpRequestMessage request, AuthorizeAuthenticationRequest<DevClient> details, LoginResult<DevUser> login, Scope? scope)
        {
            if (!config.Prompt || request.Options.TryGetValue(AdminUser, out _)) return new() { Approved = true };
            var target = request.RequestUri!.PathAndQuery;
            lock (gate)
            {
                if (SessionId(request) is not { } key || !sessions.TryGetValue(key, out var current) || current.User.Id != login.User?.Id) return new();
                if (decisions.Remove(key, out var decision) && decision.Path == target) return new() { Approved = decision.Approved };
                return new() { Response = Page(target, key, details.Client.Id, scope) };
            }
        }

        private async Task<HttpResponseMessage> FormAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var path = request.RequestUri!.AbsolutePath;
            if (request.Method == HttpMethod.Get && path == "/login") { var query = ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(request.RequestUri.Query.TrimStart('?'))).ToDictionary(StringComparer.Ordinal); return Page(DirectClient.SafeReturnTo(query.GetValueOrDefault("return_to")) ?? "/"); }
            if (request.Method != HttpMethod.Post) return new(HttpStatusCode.MethodNotAllowed);
            if (request.Content?.Headers.ContentType?.MediaType != "application/x-www-form-urlencoded") return new(HttpStatusCode.BadRequest);
            var fields = ProtocolText.DecodeForm(await request.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false)).ToDictionary(StringComparer.Ordinal);
            if (!fields.TryGetValue("form_token", out var token)) return new(HttpStatusCode.Forbidden);
            Form form;
            lock (gate)
            {
                if (!forms.Remove(Digest(token), out form!) || form.Path != path || clock.GetUtcNow() - form.Time >= TimeSpan.FromMinutes(10) || form.Target != fields.GetValueOrDefault("return_to")) return new(HttpStatusCode.Forbidden);
            }
            var result = new HttpResponseMessage(HttpStatusCode.SeeOther);
            result.Headers.Location = new Uri(form.Target, UriKind.Relative);
            if (form.Session == null)
            {
                DevUser? person = null;
                if (fields.TryGetValue("as", out var quick))
                {
                    if (IPAddress.IsLoopback(config.Address)) person = config.Users.Values.FirstOrDefault(u => u.Username == quick);
                }
                else if (fields.TryGetValue("username", out var name) && fields.TryGetValue("password", out var password))
                    person = await users.GetAuthenticatedAsync(name, password, ct).ConfigureAwait(false);
                if (person == null) { result.Dispose(); return Page(form.Target, status: HttpStatusCode.Unauthorized); }
                var session = NewSession(person, form.Target);
                if (SessionId(request) is { } previous) lock (gate) { sessions.Remove(previous); decisions.Remove(previous); }
                result.Headers.TryAddWithoutValidation("Set-Cookie", CookieHeader(session.Expose()));
            }
            else lock (gate)
            {
                if (SessionId(request) != form.Session || !sessions.ContainsKey(form.Session)) { result.Dispose(); return new(HttpStatusCode.Forbidden); }
                decisions[form.Session] = (form.Target, fields.GetValueOrDefault("decision") == "approve");
            }
            return result;
        }
    }
}
