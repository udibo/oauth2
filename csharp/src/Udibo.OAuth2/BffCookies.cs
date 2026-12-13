using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

/// <summary>Browser policy for sending cookies across sites.</summary>
/// <example><code>
/// static BffCookieOptions BrowserCookie() =&gt; new() { Secure = true, SameSite = BffSameSite.Lax };
/// </code></example>
public enum BffSameSite
{
    /// <summary>Include on top-level safe navigations such as a sign-in callback.</summary>
    Lax,
    /// <summary>Only send in same-site contexts. Cross-site sign-in callbacks will omit the cookie.</summary>
    Strict,
    /// <summary>Allow cross-site requests. Requires Secure.</summary>
    None
}

/// <summary>Cookie policy. Defaults to a host-only, Secure, HttpOnly cookie at the root.</summary>
/// <example><code>
/// static BffCookieOptions BrowserCookie() =&gt; new() { Secure = true, SameSite = BffSameSite.Lax };
/// </code></example>
public sealed record BffCookieOptions
{
    /// <summary>Explicit cookie name. The default has the __Host- prefix when possible.</summary>
    public string? Name { get; init; }
    /// <summary>Restrict to secure connections. Disable only for local HTTP development.</summary>
    public bool Secure { get; init; } = true;
    /// <summary>Path for both creation and deletion.</summary>
    public string Path { get; init; } = "/";
    /// <summary>Domain attribute. Omit for a host-only cookie.</summary>
    public string? Domain { get; init; }
    /// <summary>Cross-site policy.</summary>
    public BffSameSite SameSite { get; init; } = BffSameSite.Lax;

    internal string Resolve(string fallback)
    {
        static bool Unsafe(string attribute) => attribute.Any(c => c is < ' ' or > '~' or ';');
        if (string.IsNullOrEmpty(Path) || Path[0] != '/' || Unsafe(Path) || Domain != null && Unsafe(Domain)) throw new ArgumentException("Invalid cookie attribute.");
        if (!Enum.IsDefined(SameSite) || SameSite == BffSameSite.None && !Secure) throw new ArgumentException("Invalid SameSite policy.");
        bool host = Secure && Path == "/" && string.IsNullOrEmpty(Domain);
        string result = Name ?? (host ? "__Host-" + fallback : fallback);
        if (result.Length == 0 || result.Any(c => !char.IsAsciiLetterOrDigit(c) && !"_!#$%&'*.^`|~+-".Contains(c, StringComparison.Ordinal)) ||
            !host && result.StartsWith("__Host-", StringComparison.OrdinalIgnoreCase) || !Secure && result.StartsWith("__Secure-", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Cookie name conflicts with its attributes.");
        return result;
    }
}

internal static class BffCookies
{
    private static readonly UTF8Encoding Utf8 = new(false, true);
    internal static SealKey Derive(Secret secret, string purpose, string? context)
    {
        ArgumentNullException.ThrowIfNull(secret);
        if (Utf8.GetByteCount(secret.Expose()) < 16) throw new ArgumentException("Use at least 16 bytes of key material.", nameof(secret));
        string info = context == null ? purpose : purpose + ":context:" + context;
        if (context is { Length: 0 } || Utf8.GetByteCount(info) > 1024) throw new ArgumentException("Invalid key context.", nameof(context));
        return SealKey.Derive(secret, info);
    }
    internal static string? Read(HttpRequestMessage request, string name)
    {
        if (name.Length == 0 || name.Any(c => c is < '!' or > '~' or ';' or '=' or '"' or '\\') || !request.Headers.TryGetValues("Cookie", out var headers)) return null;
        foreach (var header in headers)
            foreach (var pair in header.Split(';'))
            {
                int at = pair.IndexOf('=', StringComparison.Ordinal);
                if (at < 0 || !pair.AsSpan(0, at).Trim(" \t").SequenceEqual(name)) continue;
                string value = pair.AsSpan(at + 1).Trim(" \t").ToString();
                if (value is ['"', .., '"']) value = value[1..^1];
                if (value.All(c => c is >= ' ' and <= '~' and not ('"' or '\\'))) return Decode(value);
            }
        return null;
    }
    private static string Decode(string text)
    {
        if (!text.Contains('%', StringComparison.Ordinal)) return text;
        var result = new StringBuilder(text.Length);
        byte[] bytes = new byte[text.Length / 3];
        for (int i = 0; i < text.Length;)
        {
            int start = i, count = 0;
            while (i + 2 < text.Length && text[i] == '%' && byte.TryParse(text.AsSpan(i + 1, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var b))
            {
                bytes[count++] = b;
                i += 3;
            }
            if (count == 0) { result.Append(text[i++]); continue; }
            try { result.Append(Utf8.GetString(bytes, 0, count)); }
            catch (DecoderFallbackException) { result.Append(text, start, i - start); }
        }
        return result.ToString();
    }
    internal static void Write(HttpResponseMessage response, string name, BffCookieOptions options, Secret? value, TimeSpan? lifetime)
    {
        var text = new StringBuilder(name).Append('=');
        if (value is null) lifetime = TimeSpan.Zero;
        else text.Append(Uri.EscapeDataString(value.Expose()));
        if (lifetime is { } age) text.Append("; Max-Age=").Append(Math.Clamp(Math.Ceiling(age.TotalSeconds), 0, 34560000).ToString(CultureInfo.InvariantCulture));
        if (!string.IsNullOrEmpty(options.Domain)) text.Append("; Domain=").Append(options.Domain);
        text.Append("; Path=").Append(options.Path).Append("; HttpOnly");
        if (options.Secure) text.Append("; Secure");
        text.Append("; SameSite=").Append(options.SameSite);
        if (!response.Headers.TryAddWithoutValidation("Set-Cookie", text.ToString())) throw new InvalidOperationException("Cannot write cookie.");
    }
}

/// <summary>Encrypted pending sign-ins in a browser cookie. Consumption is atomic within one bound handle. Independent requests can present the same cookie snapshot. Use server-side transactional storage to prevent cross-request replay.</summary>
/// <example><code>
/// static EncryptedCookieAuthRequestStorage Cookies(Secret key) =&gt; new(key, keyContext: "notes-production");
/// </code></example>
public sealed class EncryptedCookieAuthRequestStorage : IDisposable
{
    private readonly SealKey key;
    private readonly TimeProvider clock;
    private readonly int maxPending;
    private readonly BffCookieOptions cookie;
    private readonly TimeSpan lifetime;

    /// <summary>Use an application-specific context and a random secret with at least 32 bytes of entropy.</summary>
    public EncryptedCookieAuthRequestStorage(Secret secret, string? keyContext = null, BffCookieOptions? cookie = null, TimeProvider? clock = null, TimeSpan? lifetime = null, int maxPending = 3)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxPending);
        this.maxPending = maxPending;
        this.clock = clock ?? TimeProvider.System;
        this.cookie = cookie ?? new();
        this.lifetime = lifetime ?? AuthRequestRecord.Lifetime;
        if (this.lifetime < TimeSpan.FromMilliseconds(1)) throw new ArgumentOutOfRangeException(nameof(lifetime));
        CookieName = this.cookie.Resolve("oauth2_auth_request");
        key = BffCookies.Derive(secret, "udibo:oauth2:bff:auth-request-cookie:v1", keyContext);
    }
    /// <summary>Resolved cookie name including any security prefix.</summary>
    public string CookieName { get; }
    /// <summary>Bind to one HTTP exchange. Reuse this handle throughout the request. The response receives Set-Cookie headers.</summary>
    public IAuthRequestStorage ForRequest(HttpRequestMessage request, HttpResponseMessage response)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(response);
        return new Bound(this, response, Read(BffCookies.Read(request, CookieName)));
    }
    /// <inheritdoc/>
    public void Dispose() => key.Dispose();

    private List<Entry> Read(string? value)
    {
        if (string.IsNullOrEmpty(value) || key.Unseal(value) is not { } bytes) return [];
        try
        {
            if (JsonNode.Parse(bytes, documentOptions: new() { AllowDuplicateProperties = false }) is not JsonObject states) return [];
            List<Entry> result = [];
            foreach (var item in states)
            {
                if (item.Key.Length == 0 || item.Key == Secret.Placeholder || item.Value is not JsonObject record) continue;
                try { result.Add(new(item.Key, StoredAuthRequestRecord.FromJson(record).Restore())); }
                catch (Exception e) when (e is JsonException or FormatException or ArgumentException or InvalidOperationException or OverflowException) { continue; }
            }
            return result;
        }
        catch (Exception ex) when (ex is JsonException or FormatException or ArgumentException or InvalidOperationException or OverflowException) { return []; }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); }
    }
    private sealed record Entry(string State, AuthRequestRecord Record);
    private sealed class Bound(EncryptedCookieAuthRequestStorage owner, HttpResponseMessage response, List<Entry> entries) : IAuthRequestStorage
    {
        private readonly Lock gate = new();
        private bool Live(AuthRequestRecord record, long now)
        {
            var age = now - record.CreatedAt.ToUnixTimeMilliseconds();
            return age >= 0 && age < owner.lifetime.Ticks / TimeSpan.TicksPerMillisecond;
        }
        private void Write(IEnumerable<Entry> candidate)
        {
            var next = candidate.Take(owner.maxPending).ToList();
            while (next.Count > 0)
            {
                JsonObject states = new();
                foreach (var entry in next) states[entry.State] = entry.Record.ToStored().ExposeJson();
                var bytes = Encoding.UTF8.GetBytes(states.ToJsonString());
                Secret sealedValue;
                try { sealedValue = owner.key.Seal(bytes); }
                finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); }
                if (owner.CookieName.Length + 1 + sealedValue.Expose().Length <= 3900)
                {
                    BffCookies.Write(response, owner.CookieName, owner.cookie, sealedValue, owner.lifetime);
                    entries = next;
                    return;
                }
                if (next.Count == 1) throw new InvalidOperationException("The pending sign-in exceeds the browser cookie budget.");
                next.RemoveAt(next.Count - 1);
            }
            BffCookies.Write(response, owner.CookieName, owner.cookie, null, null);
            entries = next;
        }
        private IEnumerable<Entry> Others(string state, long now) => entries.Where(e => e.State != state && Live(e.Record, now)).OrderByDescending(e => e.Record.CreatedAt.ToUnixTimeMilliseconds());
        private AuthRequestRecord? Read(string state, bool take, CancellationToken ct)
        {
            lock (gate)
            {
                ct.ThrowIfCancellationRequested();
                var now = owner.clock.GetUtcNow().ToUnixTimeMilliseconds();
                var record = entries.Find(e => e.State == state && Live(e.Record, now))?.Record;
                if (record != null && take) Write(Others(state, now));
                return record;
            }
        }
        public Task<AuthRequestRecord?> GetAsync(string state, CancellationToken cancellationToken = default) => Task.FromResult(Read(state, false, cancellationToken));
        public Task<AuthRequestRecord?> TakeAsync(string state, CancellationToken cancellationToken = default) => Task.FromResult(Read(state, true, cancellationToken));
        public Task SetAsync(string state, AuthRequestRecord value, CancellationToken cancellationToken = default)
        {
            ArgumentException.ThrowIfNullOrEmpty(state);
            if (state == Secret.Placeholder) throw new ArgumentException("Invalid state.", nameof(state));
            ArgumentNullException.ThrowIfNull(value);
            lock (gate)
            {
                cancellationToken.ThrowIfCancellationRequested();
                long now = owner.clock.GetUtcNow().ToUnixTimeMilliseconds();
                var others = Others(state, now);
                Write(Live(value, now) ? others.Prepend(new(state, value)) : others);
            }
            return Task.CompletedTask;
        }
        public Task DeleteAsync(string state, CancellationToken cancellationToken = default)
        {
            lock (gate) { cancellationToken.ThrowIfCancellationRequested(); Write(Others(state, owner.clock.GetUtcNow().ToUnixTimeMilliseconds())); }
            return Task.CompletedTask;
        }
        public Task ClearAsync(CancellationToken cancellationToken = default)
        {
            lock (gate) { cancellationToken.ThrowIfCancellationRequested(); Write([]); }
            return Task.CompletedTask;
        }
    }
}
