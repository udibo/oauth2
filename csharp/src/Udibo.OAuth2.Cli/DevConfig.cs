using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Cli;

internal static partial class Program
{
    private const string DevHelp = "Usage: udibo-oauth2 idp dev [--config <file>] [--hostname <host>] [--port <number>] [--issuer <url>] [--admin-token <token>] [--unsafe-remote-access]\nRuns an in-memory development provider. Use IDP_ADMIN_TOKEN (16 or more characters) and IDP_SIGNING_KEY to supply secrets. Default: 127.0.0.1 port 9000.";
    internal sealed record DevUser(string Id, string Username, Secret Password, JsonObject Claims) : IUser
    {
        public override string ToString() => Id;
    }
    internal sealed record DevClient(string Id, Secret? Secret, string? Owner, IReadOnlySet<GrantType> Grants, IReadOnlyList<string> RedirectUris, IReadOnlyList<string> PostLogoutRedirectUris, AccessTokenFormat AccessTokenFormat, string? Audience, SigningAlgorithm? IdTokenSignedResponseAlgorithm, SigningAlgorithm? AccessTokenSignedResponseAlgorithm) : IClient
    {
        public override string ToString() => Id;
    }

    internal sealed class DevConfig
    {
        internal required string Host { get; init; }
        internal required IPAddress Address { get; init; }
        internal required int Port { get; init; }
        internal Uri? Issuer { get; init; }
        internal required Secret Admin { get; init; }
        internal bool Pinned { get; init; }
        internal required SigningKeys Keys { get; init; }
        internal required Scope Scopes { get; init; }
        internal required TimeSpan Lifetime { get; init; }
        internal required bool Prompt { get; init; }
        internal required bool PkceRequired { get; init; }
        internal required HashSet<string> Origins { get; init; }
        internal required Dictionary<string, DevUser> Users { get; init; }
        internal required Dictionary<string, DevClient> Clients { get; init; }
        internal required HashSet<string> Grants { get; init; }
    }

    private static CommandError BadConfig() => new("Invalid idp dev configuration. Check the field names, credentials, algorithms and client registrations.");
    private static JsonObject Fields(JsonNode? value, params string[] allowed)
    {
        if (value is not JsonObject obj || obj.Any(p => p.Value == null || !allowed.Contains(p.Key, StringComparer.Ordinal))) throw BadConfig();
        return obj;
    }
    private static string Required(JsonNode? node) => node?.GetValue<string>() is { Length: > 0 } text ? text : throw BadConfig();
    private static string? Read(JsonObject obj, string field) => obj.TryGetPropertyValue(field, out var value) ? Required(value) : null;
    private static string[] Values(JsonNode? array, params string[] fallback) => array == null ? fallback : array.AsArray().Select(Required).ToArray();
    private static JsonNode? Parse(string text) => JsonNode.Parse(text, documentOptions: new() { AllowDuplicateProperties = false });

    internal static async Task<DevConfig> LoadAsync(string[] args, Func<string, string?> env, CancellationToken ct)
    {
        var flags = new Dictionary<string, string>(StringComparer.Ordinal);
        bool remote = false;
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--unsafe-remote-access") { remote = true; continue; }
            var option = args[i].Split('=', 2);
            if (option[0] is not ("--port" or "--hostname" or "--config" or "--issuer" or "--admin-token")) throw new CommandError(DevHelp);
            var value = option.Length == 2 ? option[1] : ++i < args.Length ? args[i] : "";
            if (value.Length == 0 || value.StartsWith("--", StringComparison.Ordinal)) throw new CommandError("Missing idp dev option value.");
            flags[option[0]] = value;
        }
        var raw = flags.TryGetValue("--config", out var path) ? Parse(await File.ReadAllTextAsync(path, ct).ConfigureAwait(false)) : new JsonObject();
        var source = Fields(raw, "hostname", "port", "issuer", "consent", "signingKey", "signingAlgorithms", "grants", "requirePKCE", "scopesSupported", "accessTokenLifetime", "users", "clients", "corsOrigins");
        var host = flags.GetValueOrDefault("--hostname") ?? Read(source, "hostname") ?? "127.0.0.1";
        var port = flags.TryGetValue("--port", out var number) ? int.Parse(number, NumberStyles.None, CultureInfo.InvariantCulture) : source["port"]?.GetValue<int>() ?? 9000;
        if (port is < 0 or > 65535) throw new CommandError("Expected port 0 to 65535.");
        if (!IPAddress.TryParse(host, out var address)) address = (await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false)).FirstOrDefault() ?? throw BadConfig();
        if (!IPAddress.IsLoopback(address) && !remote) throw new CommandError("idp dev binds loopback by default. Remote access requires --unsafe-remote-access.");
        var issuer = flags.GetValueOrDefault("--issuer") ?? Read(source, "issuer");
        if (issuer != null && (!Uri.TryCreate(issuer, UriKind.Absolute, out var url) || !EndpointHttp.Safe(url, false) || url.Query.Length != 0 || url.AbsolutePath != "/")) throw BadConfig();
        var admin = flags.GetValueOrDefault("--admin-token") ?? env("IDP_ADMIN_TOKEN");
        if (admin is { Length: < 16 }) throw new CommandError("IDP_ADMIN_TOKEN must have at least 16 characters.");
        var signers = source["signingKey"];
        if (signers != null && source.ContainsKey("signingAlgorithms")) throw BadConfig();
        if (env("IDP_SIGNING_KEY") is { Length: > 0 } secret) signers = Parse(secret) ?? throw BadConfig();
        var keys = signers == null ? new SigningKeys(Values(source["signingAlgorithms"], "ES256", "RS256").Select(alg => SigningKey.Generate(Algorithm(alg)))) : new SigningKeys((signers is JsonArray array ? array.AsEnumerable() : [signers]).Select(jwk => SigningKey.Import(new(jwk?.ToJsonString() ?? throw BadConfig()))));
        var users = new Dictionary<string, DevUser>(StringComparer.Ordinal);
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in (source["users"] ?? Parse("""[{"id":"user-alice","username":"alice@example.com","password":"password","claims":{"name":"Alice Example","email":"alice@example.com","email_verified":true}}]"""))!.AsArray())
        {
            var user = Fields(entry, "id", "username", "password", "claims");
            var id = Required(user["id"]);
            var name = Required(user["username"]);
            if (!names.Add(name)) throw BadConfig();
            var claims = user["claims"]?.AsObject() ?? new();
            if (!claims.ContainsKey("preferred_username")) claims["preferred_username"] = name;
            users.Add(id, new(id, name, new(Required(user["password"])), claims));
        }
        var origins = new HashSet<string>(StringComparer.Ordinal);
        foreach (var origin in Values(source["corsOrigins"]))
        {
            if (!Uri.TryCreate(origin, UriKind.Absolute, out var u) || u.Scheme is not ("http" or "https") || u.GetLeftPart(UriPartial.Authority) != origin) throw BadConfig();
            origins.Add(origin);
        }
        var clients = new Dictionary<string, DevClient>(StringComparer.Ordinal);
        foreach (var entry in (source["clients"] ?? Parse("""
        [{"id":"dev-client","secret":"dev-secret","grants":["authorization_code","refresh_token","client_credentials"],"ownerUserId":"user-alice","redirectUris":["http://localhost:3000/callback","http://localhost:5173/callback","http://localhost:8000/callback"]},
        {"id":"dev-public-client","redirectUris":["http://localhost:3000/callback","http://localhost:5173/callback","http://localhost:8000/callback"]}]
        """))!.AsArray())
        {
            var c = Fields(entry, "id", "secret", "grants", "ownerUserId", "redirectUris", "postLogoutRedirectUris", "accessTokenFormat", "audience", "idTokenSignedResponseAlg", "accessTokenSignedResponseAlg");
            var id = Required(c["id"]);
            var grants = Values(c["grants"], "authorization_code", "refresh_token").Select(GrantType.Parse).ToHashSet();
            var redirects = Values(c["redirectUris"]);
            var logout = Values(c["postLogoutRedirectUris"]).Union(redirects, StringComparer.Ordinal).ToArray();
            foreach (var redirect in logout) if (Uri.TryCreate(redirect, UriKind.Absolute, out var dest) && dest.Scheme is "http" or "https" && dest.UserInfo.Length == 0) origins.Add(dest.GetLeftPart(UriPartial.Authority));
            var owner = Read(c, "ownerUserId");
            if (grants.Contains(GrantType.AuthorizationCode) && redirects.Length == 0 || owner != null && !users.ContainsKey(owner)) throw BadConfig();
            var format = Read(c, "accessTokenFormat") switch { null or "opaque" => AccessTokenFormat.Opaque, "jwt" => AccessTokenFormat.Jwt, _ => throw BadConfig() };
            if (format == AccessTokenFormat.Opaque && (c.ContainsKey("audience") || c.ContainsKey("accessTokenSignedResponseAlg"))) throw BadConfig();
            SigningAlgorithm? Select(string field)
            {
                if (Read(c, field) is not { } alg) return null;
                var selected = Algorithm(alg);
                _ = keys.Select(selected);
                return selected;
            }
            clients.Add(id, new(id, Read(c, "secret") is { } password ? new(password) : null, owner, grants, redirects, logout, format, Read(c, "audience"), Select("idTokenSignedResponseAlg"), Select("accessTokenSignedResponseAlg")));
        }
        string[] builtIn = ["authorization_code", "refresh_token", "client_credentials", "password"];
        var enabled = Fields(source["grants"] ?? new JsonObject(), builtIn);
        var lifetime = source["accessTokenLifetime"]?.GetValue<int>() ?? 3600;
        if (lifetime < 1) throw BadConfig();
        return new()
        {
            Host = host,
            Port = port,
            Address = address,
            Issuer = issuer == null ? null : new(issuer),
            Admin = admin == null ? Pkce.GenerateVerifier() : new(admin),
            Keys = keys,
            Pinned = signers != null,
            PkceRequired = source["requirePKCE"]?.GetValue<bool>() ?? true,
            Prompt = Read(source, "consent") switch { "prompt" => true, null or "auto" => false, _ => throw BadConfig() },
            Lifetime = TimeSpan.FromSeconds(lifetime),
            Users = users,
            Clients = clients,
            Origins = origins,
            Grants = builtIn.Where(g => enabled[g]?.GetValue<bool>() ?? g != "password").ToHashSet(StringComparer.Ordinal),
            Scopes = Scope.Parse(string.Join(' ', Values(source["scopesSupported"], "openid", "profile", "email", "offline_access")))
        };
    }
}
