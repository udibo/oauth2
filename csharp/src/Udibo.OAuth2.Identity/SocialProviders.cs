using System.Globalization;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Identity;

/// <summary>Credentials and permissions for a provider with fixed OAuth endpoints.</summary>
/// <example><code>
/// static IExternalProvider Configure(SocialProviderOptions options) =&gt; ExternalProviders.GitHub(options);
/// </code></example>
public sealed record SocialProviderOptions
{
    /// <summary>Registered application identifier.</summary>
    public required string ClientId { get; init; }
    /// <summary>Application credential.</summary>
    public required Secret ClientSecret { get; init; }
    /// <summary>Override the provider's profile and email permissions.</summary>
    public Scope? Scopes { get; init; }
    /// <summary>Time source for request deadlines.</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    /// <summary>Optional dedicated transport with automatic redirects disabled.</summary>
    public HttpClient? HttpClient { get; init; }
}

/// <summary>External sign-in connectors with predefined endpoints and profile mappings.</summary>
public static partial class ExternalProviders
{
    /// <summary>Use Discord's identify and email permissions.</summary>
    public static OAuth2Provider Discord(SocialProviderOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return new(options.HttpClient ?? ProviderHttp.PublicClient, new()
        {
            Id = "discord",
            DisplayName = "Discord",
            Clock = options.Clock,
            ClientId = options.ClientId,
            ClientSecret = options.ClientSecret,
            DefaultScopes = options.Scopes ?? Scope.Parse("identify email"),
            Issuer = "https://discord.com",
            RequireIssuer = true,
            UsesPkce = true,
            AuthorizationEndpoint = "https://discord.com/api/oauth2/authorize",
            TokenEndpoint = "https://discord.com/api/oauth2/token",
            UserInfoEndpoint = "https://discord.com/api/users/@me",
            MapProfile = (json, _) =>
            {
                var subject = ProviderHttp.Text(json["id"]) ?? "";
                var avatar = ProviderHttp.Text(json["avatar"]);
                string? picture = null;
                if (avatar is not null && subject.Length > 0 && subject.All(char.IsAsciiDigit))
                {
                    bool animated = avatar.StartsWith("a_", StringComparison.Ordinal);
                    var hash = animated ? avatar[2..] : avatar;
                    if (hash.Length is > 0 and <= 64 && hash.All(char.IsAsciiHexDigitLower))
                        picture = $"https://cdn.discordapp.com/avatars/{subject}/{avatar}." + (animated ? "gif" : "png");
                }
                return new() { Subject = subject, Email = ProviderHttp.Text(json["email"]), EmailVerified = ProviderHttp.Flag(json["verified"]), Name = ProviderHttp.Text(json["global_name"]) is { Length: > 0 } name ? name : ProviderHttp.Text(json["username"]), Picture = picture };
            }
        });
    }
    /// <summary>Use GitHub's PKCE flow and select a primary email with its own verification status.</summary>
    public static IExternalProvider GitHub(SocialProviderOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrEmpty(options.ClientId);
        ArgumentNullException.ThrowIfNull(options.Clock);
        ArgumentException.ThrowIfNullOrEmpty(options.ClientSecret?.Expose());
        return new GitHubConnector(options);
    }

    private sealed class GitHubConnector(SocialProviderOptions options) : IExternalProvider
    {
        private static readonly Uri Authorize = new("https://github.com/login/oauth/authorize");
        private static readonly Uri Token = new("https://github.com/login/oauth/access_token");
        private static readonly Uri User = new("https://api.github.com/user");
        private static readonly Uri Emails = new("https://api.github.com/user/emails");
        private readonly HttpClient http = options.HttpClient ?? ProviderHttp.PublicClient;
        public string Id => "github";
        public string DisplayName => "GitHub";
        public bool UsesPkce => true;
        public bool UsesNonce => false;
        public Scope DefaultScopes { get; } = options.Scopes ?? Scope.Parse("read:user user:email");
        public Task<Secret> BuildAuthorizationUrlAsync(ExternalAuthTransient transient, Scope scopes, string? prompt = null, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(scopes);
            ExternalAuthFlow.Validate(this, transient);
            return ProviderHttp.AuthorizeAsync(Authorize, options.ClientId, transient, scopes.ToString(), prompt, [], cancellationToken, false);
        }
        private static string? Subject(JsonNode? value)
        {
            if (value is JsonValue node && node.TryGetValue<long>(out var number) && number is > 0 and <= 9007199254740991) return number.ToString(CultureInfo.InvariantCulture);
            var text = ProviderHttp.Text(value);
            return text is { Length: > 0 and <= 20 } && text[0] != '0' && text.All(char.IsAsciiDigit) && ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out _) ? text : null;
        }
        public async Task<ExternalProfile> FetchProfileAsync(ExternalAuthTransient transient, Secret code, string? issuer = null, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(code);
            ExternalAuthFlow.Validate(this, transient);
            if (code.Expose().Length == 0) throw new ExternalAuthException(Id, ExternalAuthErrorCode.InvalidCallback);
            ProviderHttp.CheckIssuer(Id, "https://github.com", issuer, false);
            var result = await ProviderHttp.TokenAsync(http, options.Clock, Id, Token, new(StringComparer.Ordinal)
            {
                ["client_id"] = options.ClientId,
                ["client_secret"] = options.ClientSecret.Expose(),
                ["redirect_uri"] = transient.RedirectUri,
                ["code"] = code.Expose(),
                ["code_verifier"] = transient.CodeVerifier!.Expose()
            }, cancellationToken).ConfigureAwait(false);
            var bearer = ProviderHttp.Credential(Id, result["access_token"]);
            var user = await ProviderHttp.GetAsync(http, options.Clock, Id, User, bearer, cancellationToken).ConfigureAwait(false) as JsonObject ?? throw ProviderHttp.Refused(Id);
            var subject = Subject(user["id"]) ?? throw ProviderHttp.Refused(Id);
            var emails = await ProviderHttp.GetAsync(http, options.Clock, Id, Emails, bearer, cancellationToken, true).ConfigureAwait(false) as JsonArray;
            JsonObject? chosen = null;
            if (emails != null)
            {
                user["emails"] = emails;
                var valid = emails.OfType<JsonObject>().Where(e => ProviderHttp.Text(e["email"]) is { Length: > 0 }).ToList();
                chosen = valid.Find(e => ProviderHttp.Flag(e["primary"])) ?? valid.Find(e => ProviderHttp.Flag(e["verified"])) ?? valid.FirstOrDefault();
            }
            return new() { Provider = Id, Subject = subject, Email = ProviderHttp.Text(chosen?["email"]) ?? ProviderHttp.Text(user["email"]), EmailVerified = ProviderHttp.Flag(chosen?["verified"]), Picture = ProviderHttp.Text(user["avatar_url"]), Name = ProviderHttp.Text(user["name"]), Raw = user };
        }
    }
}
