using System.Collections.Immutable;
using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Udibo.OAuth2;
using Udibo.OAuth2.Identity;

internal sealed partial class IdentityControl
{
    private static Scope? ReadScopes(JsonNode? node) => node is null ? null : Scope.Parse(string.Join(' ', node.AsArray().Select(Text)));
#pragma warning disable CA2000 // Ownership transfers to HttpClient and its delegating handler. Close disposes the chain on reset and shutdown.
    private sealed class FakeTransport(JsonObject upstream, List<string> unmapped) : DelegatingHandler(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false })
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var target = request.RequestUri!;
            if (upstream[target.Host] is not { } address) { unmapped.Add(target.Host); throw new HttpRequestException(); }
            var fake = new Uri(Text(address));
            if (!fake.IsLoopback || fake.Scheme != "http" || fake.UserInfo.Length > 0) throw new FormatException();
            request.RequestUri = new Uri(fake.GetLeftPart(UriPartial.Authority) + target.PathAndQuery);
            request.Headers.Add("x-forwarded-host", target.Host);
            try { return await base.SendAsync(request, cancellationToken).ConfigureAwait(false); }
            finally { request.RequestUri = target; }
        }
    }
    private sealed partial class State
    {
        private HttpClient? upstreamClient;
        private readonly List<string> unmapped = [];
        private ExternalAuthFlow? flow;
        private ExternalAuthException? configError;
        private readonly Dictionary<string, JsonObject> transactions = new(StringComparer.Ordinal);
        internal void Close() => upstreamClient?.Dispose();
        private void ConfigureExternal(JsonObject config)
        {
            var settings = Settings(config, "upstream");
            upstreamClient = new HttpClient(new FakeTransport(settings, unmapped)) { Timeout = Timeout.InfiniteTimeSpan };
            try
            {
                var provider = Text(config["provider"]) switch
                {
                    "apple" => Apple(config, upstreamClient),
                    "oidc" => OpenId(config, upstreamClient),
                    "microsoft" => ExternalProviders.Microsoft(Social(config, upstreamClient), (string?)config["audience"] ?? ""),
                    "google" => ExternalProviders.Google(Social(config, upstreamClient), Party(config)),
                    "github" => ExternalProviders.GitHub(Social(config, upstreamClient)),
                    "discord" => ExternalProviders.Discord(Social(config, upstreamClient)),
                    "oauth2" => Generic(config, upstreamClient),
                    _ => throw new FormatException()
                };
                flow = new(provider, clock, Duration(config, "max_transient_age_ms"));
            }
            catch (ExternalAuthException error) { configError = error; }
            catch { Close(); throw; }
        }
#pragma warning restore CA2000
        private IExternalProvider Apple(JsonObject config, HttpClient http)
        {
            Check(config, "upstream", "provider", "client_id", "team_id", "key_id", "private_key", "scopes", "max_transient_age_ms");
            var clientId = Text(config["client_id"]);
            var factory = new AppleClientSecretFactory(new() { Clock = clock, ClientId = clientId, TeamId = Text(config["team_id"]), KeyId = Text(config["key_id"]), PrivateKey = new(Text(config["private_key"])) });
            return ExternalProviders.Apple(new() { Clock = clock, ClientId = clientId, ClientSecretAsync = factory.GetAsync, Scopes = ReadScopes(config["scopes"]) ?? Scope.Parse("name email"), HttpClient = http });
        }
        private static AzpPolicy Party(JsonObject config) => (string?)config["azp"] switch { null or "conditional" => AzpPolicy.Conditional, "ignore" => AzpPolicy.Ignore, _ => throw new FormatException() };
        private static ClientAuthenticationMethod? Method(JsonObject config) => (string?)config["token_endpoint_auth_method"] is { } method ? ClientAuthenticationMethod.Parse(method) : null;
        private OidcProvider OpenId(JsonObject config, HttpClient http)
        {
            Check(config, "upstream", "issuer", "provider", "client_id", "client_secret", "token_endpoint_auth_method", "scopes", "azp", "max_transient_age_ms");
            return new(new()
            {
                Issuer = Text(config["issuer"]),
                ClientId = Text(config["client_id"]),
                ClientSecret = config["client_secret"] is { } secret ? new(Text(secret)) : null,
                AuthenticationMethod = Method(config),
                Clock = clock,
                HttpClient = http,
                Scopes = ReadScopes(config["scopes"]) ?? Scope.Parse("openid email profile"),
                AuthorizedParty = Party(config)
            });
        }
        private SocialProviderOptions Social(JsonObject config, HttpClient http)
        {
            if (Text(config["provider"]) == "google") Check(config, "provider", "upstream", "client_id", "client_secret", "scopes", "azp", "max_transient_age_ms");
            else if (Text(config["provider"]) == "microsoft") Check(config, "provider", "upstream", "client_id", "client_secret", "audience", "scopes", "max_transient_age_ms");
            else Check(config, "provider", "upstream", "client_id", "client_secret", "scopes", "max_transient_age_ms");
            return new() { ClientId = Text(config["client_id"]), ClientSecret = new(Text(config["client_secret"])), Scopes = ReadScopes(config["scopes"]), HttpClient = http, Clock = clock };
        }
        private OAuth2Provider Generic(JsonObject config, HttpClient http)
        {
            Check(config, "upstream", "provider", "client_id", "client_secret", "token_endpoint_auth_method", "authorization_endpoint", "token_endpoint", "userinfo_endpoint", "issuer", "require_iss", "uses_pkce", "scopes", "scope_separator", "authorization_params", "max_transient_age_ms");
            static string? Field(JsonNode? value) => value is JsonValue node && node.TryGetValue<string>(out var text) ? text : null;
            return new OAuth2Provider(http, new()
            {
                Id = "oauth2",
                DisplayName = "Example",
                Clock = clock,
                ClientId = Text(config["client_id"]),
                ClientSecret = new(Text(config["client_secret"])),
                AuthenticationMethod = Method(config) ?? ClientAuthenticationMethod.ClientSecretPost,
                AuthorizationEndpoint = Text(config["authorization_endpoint"]),
                TokenEndpoint = Text(config["token_endpoint"]),
                UserInfoEndpoint = (string?)config["userinfo_endpoint"],
                Issuer = (string?)config["issuer"],
                RequireIssuer = (bool?)config["require_iss"] ?? false,
                UsesPkce = (bool?)config["uses_pkce"] ?? false,
                DefaultScopes = ReadScopes(config["scopes"]) ?? Scope.Parse("profile email"),
                ScopeSeparator = (string?)config["scope_separator"] ?? " ",
                AuthorizationParameters = Settings(config, "authorization_params").ToImmutableDictionary(x => x.Key, x => Text(x.Value), StringComparer.Ordinal),
                MapProfile = (json, _) => new()
                {
                    Subject = Field(json["id"]) ?? (json["id"] is JsonValue value && value.TryGetValue<long>(out var number) && number is >= -9007199254740991 and <= 9007199254740991 ? number.ToString(CultureInfo.InvariantCulture) : ""),
                    Email = Field(json["email"]),
                    Name = Field(json["name"]),
                    Picture = Field(json["picture"]),
                    GivenName = Field(json["given_name"]),
                    FamilyName = Field(json["family_name"]),
                    EmailVerified = json["email_verified"] is JsonValue flag && flag.TryGetValue<bool>(out var yes) && yes
                }
            });
        }
        private string Save(JsonObject transaction)
        {
            var handle = Guid.NewGuid().ToString("N");
            transactions.Add(handle, transaction);
            return handle;
        }
        private static IEnumerable<KeyValuePair<string, string>> Parameters(JsonObject values)
        {
            foreach (var (name, value) in values)
            {
                if (value is JsonArray list) { foreach (var item in list) yield return new(name, Text(item)); }
                else yield return new(name, Text(value));
            }
        }
        private async Task<JsonObject> ExternalAsync(Call call, CancellationToken ct)
        {
            if (configError != null) throw configError;
            var active = flow ?? throw new FormatException();
            var args = call.Args;
            if (call.Op == "external.start")
            {
                var start = await active.StartAsync(Text(args["redirect_uri"]), ReadScopes(args["scopes"]), (string?)args["prompt"], ct).ConfigureAwait(false);
                var uri = new Uri(start.Url.Expose());
                var query = new JsonObject();
                foreach (var group in ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(uri.Query[1..])).GroupBy(p => p.Key, StringComparer.Ordinal))
                    query[group.Key] = group.Count() == 1 ? JsonValue.Create(group.First().Value) : Names(group.Select(p => p.Value));
                return new() { ["url"] = new JsonObject { ["origin"] = uri.GetLeftPart(UriPartial.Authority), ["path"] = uri.AbsolutePath, ["query"] = query }, ["transient"] = Save(start.Transient.ToStored().ToJson()) };
            }
            var stored = transactions[Text(args["transient"])];
            if (call.Op == "external.alter_transient")
            {
                var copy = stored.DeepClone().AsObject();
                var changes = Object(args["set"]);
                Check(changes, "provider", "state", "redirectUri", "createdAt", "nonce", "codeVerifier");
                foreach (var pair in changes) copy[pair.Key] = pair.Value?.DeepClone();
                return new() { ["transient"] = Save(copy) };
            }
            var profile = await active.FinishAsync(StoredExternalAuthTransient.FromJson(stored).Restore(), Parameters(Object(args["params"])), ct).ConfigureAwait(false);
            return new() { ["provider"] = profile.Provider, ["subject"] = profile.Subject, ["email"] = profile.Email, ["email_verified"] = profile.EmailVerified, ["name"] = profile.Name, ["given_name"] = profile.GivenName, ["family_name"] = profile.FamilyName, ["picture"] = profile.Picture, ["raw"] = profile.Raw.DeepClone() };
        }
    }
}
