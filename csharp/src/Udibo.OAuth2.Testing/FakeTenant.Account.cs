using System.Globalization;
using System.Net;
using System.Text;

using System.Text.Json;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Testing;

public sealed partial class FakeTenant
{
    private sealed record Login(string Id, string User, DateTimeOffset Created)
    {
        internal DateTimeOffset Last { get; set; } = Created;
        internal string? UserAgent { get; init; }
        internal string? IpAddress { get; init; }
        internal Secret Cookie { get; } = Secret.RandomToken();
        internal List<Secret> Access { get; } = [];
    }
    private readonly Dictionary<string, Login> sessions = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> browsers = new(StringComparer.Ordinal);
    private static string Iso(DateTimeOffset time) => time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);

    /// <summary>Attach an external account to a test person and return its identifier.</summary>
    public string LinkAccount(string userId, string provider, string? email = null, string? displayName = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(provider);
        var id = Id();
        people[userId].Accounts.Add(id, new() { ["id"] = id, ["provider"] = provider, ["email"] = email, ["displayName"] = displayName ?? provider, ["createdAt"] = Iso(clock.GetUtcNow()) });
        return id;
    }

    private async Task EndAsync(Login login)
    {
        foreach (var access in login.Access) await server.Tokens.RevokeAsync(access.Expose(), TokenTypeHint.AccessToken, CancellationToken.None).ConfigureAwait(false);
        sessions.Remove(login.Id);
        if (browsers.GetValueOrDefault(login.User) == login.Id) browsers.Remove(login.User);
        foreach (var key in credentials.Where(e => !e.Value.ThirdParty && e.Value.Session == login.Id).Select(e => e.Key).ToArray()) credentials.Remove(key);
    }

    private async Task<HttpResponseMessage> RevokeAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var text = await request.Content!.ReadAsStringAsync(ct).ConfigureAwait(false);
        var presented = First(text, "token");
        var binding = presented == null ? null : credentials.GetValueOrDefault(Digest(presented));
        var response = await server.HandleAsync(request, ct).ConfigureAwait(false);
        if (response.IsSuccessStatusCode && binding?.Session != null && !binding.ThirdParty && sessions.TryGetValue(binding.Session, out var login))
        {
            foreach (var access in login.Access)
                if (await server.Tokens.GetTokenAsync(access.Expose(), CancellationToken.None).ConfigureAwait(false) != null) return response;
            await EndAsync(login).ConfigureAwait(false);
        }
        return response;
    }

    private static int Depth(JsonNode? node) => node switch
    {
        JsonArray a => 1 + a.Select(Depth).DefaultIfEmpty().Max(),
        JsonObject o => 1 + o.Select(pair => Depth(pair.Value)).DefaultIfEmpty().Max(),
        _ => 0
    };
    // JSON.stringify emits Unicode directly, including supplementary characters.
    private static long StringBytes(string text)
    {
        long bytes = 2 + Encoding.UTF8.GetByteCount(text);
        foreach (char c in text) bytes += c switch
        {
            '\0' => 16385,
            '\\' or '"' or '\b' or '\f' or '\n' or '\r' or '\t' => 1,
            < ' ' => 5,
            _ => 0
        };
        return bytes;
    }
    private static long MetadataBytes(JsonNode? node) => node switch
    {
        JsonObject obj => 2 + Math.Max(0, obj.Count - 1) + obj.Sum(pair => StringBytes(pair.Key) + 1 + MetadataBytes(pair.Value)),
        JsonArray array => 2 + Math.Max(0, array.Count - 1) + array.Sum(MetadataBytes),
        null => 4,
        _ => Text(node) is { } text ? StringBytes(text) : node.ToJsonString().Length
    };
    private static bool ValidMetadata(JsonObject bucket) => Depth(bucket) <= 8 && MetadataBytes(bucket) <= 16384;

    private static async Task<JsonObject?> BodyAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var text = request.Content == null ? null : await request.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(text)) return new();
        try { return JsonNode.Parse(text, documentOptions: new() { AllowDuplicateProperties = false }) as JsonObject; }
        catch (JsonException) { return null; }
    }

    private async Task<HttpResponseMessage> AccountAsync(Person user, Binding binding, HttpRequestMessage request, CancellationToken ct)
    {
        var path = request.RequestUri!.AbsolutePath;
        var body = await BodyAsync(request, ct).ConfigureAwait(false);
        if (path == "/api/account" && request.Method == HttpMethod.Patch)
        {
            if (body is not { Count: 1 } || body["userMetadata"] is not JsonObject incoming || !ValidMetadata(incoming)) return FieldError("userMetadata", "Expected a metadata object within the size and depth limits.");
            var merged = user.Metadata.DeepClone().AsObject();
            foreach (var (key, value) in incoming)
                if (value == null) merged.Remove(key); else merged[key] = value.DeepClone();
            if (!ValidMetadata(merged)) return FieldError("userMetadata", "Metadata exceeds its limits.");
            user.Metadata = merged;
        }
        else if (body is not { Count: 0 }) return Problem(400, "The request body must be empty");
        if (path == "/api/account" && (request.Method == HttpMethod.Get || request.Method == HttpMethod.Patch))
            return Json(new() { ["userMetadata"] = user.Metadata.DeepClone() });
        if (path == "/api/account/linked-accounts" && request.Method == HttpMethod.Get)
            return Json(new() { ["identities"] = new JsonArray(user.Accounts.Values.Select(a => a.DeepClone()).ToArray()), ["hasPassword"] = user.Password, ["connectable"] = new JsonArray() });
        const string links = "/api/account/linked-accounts/";
        if (path.StartsWith(links, StringComparison.Ordinal) && request.Method == HttpMethod.Delete)
        {
            var id = path[links.Length..];
            if (!user.Accounts.ContainsKey(id)) return Problem(404, "Connected account not found.");
            if (!user.Password && user.Accounts.Count == 1) return Problem(409, "This is your only way to sign in.", new() { ["reason"] = "last_method" });
            user.Accounts.Remove(id);
            return new(HttpStatusCode.NoContent);
        }
        var current = binding.Session is { } sessionId && sessions.ContainsKey(sessionId) ? sessionId : null;
        var own = sessions.Values.Where(s => s.User == user.Id);
        if (path == "/api/account/sessions" && request.Method == HttpMethod.Get)
        {
            var rows = new JsonArray();
            foreach (var login in own.OrderByDescending(s => s.Id == current).ThenByDescending(s => s.Last))
                rows.Add((JsonNode)new JsonObject { ["id"] = login.Id, ["current"] = login.Id == current, ["createdAt"] = Iso(login.Created), ["lastActiveAt"] = Iso(login.Last), ["ipAddress"] = login.IpAddress, ["userAgent"] = login.UserAgent });
            return Json(new() { ["sessions"] = rows });
        }
        if (path == "/api/account/sessions/revoke-others" && request.Method == HttpMethod.Post)
        {
            if (current == null) return Problem(409, "Session not found.", new() { ["reason"] = "current_session_required" });
            var others = own.Where(s => s.Id != current).ToArray();
            foreach (var other in others) await EndAsync(other).ConfigureAwait(false);
            return Json(new() { ["revoked"] = others.Length });
        }
        const string prefix = "/api/account/sessions/";
        if (path.StartsWith(prefix, StringComparison.Ordinal) && request.Method == HttpMethod.Delete)
        {
            var id = path[prefix.Length..];
            if (id == current) return Problem(409, "Cannot end the current session.", new() { ["reason"] = "current_session" });
            if (!sessions.TryGetValue(id, out var selected) || selected.User != user.Id) return Problem(404, "Session not found.");
            await EndAsync(selected).ConfigureAwait(false);
            return new(HttpStatusCode.NoContent);
        }
        return Problem(404, "Not found.");
    }
}
