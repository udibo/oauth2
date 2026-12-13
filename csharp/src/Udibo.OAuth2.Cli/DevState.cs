using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Udibo.OAuth2.Testing;

namespace Udibo.OAuth2.Cli;

internal static partial class Program
{
    private sealed partial class DevState : ITokenGenerator<DevClient, DevUser>
    {
        private readonly DevConfig config;
        private readonly Uri issuer;
        private readonly TimeProvider clock;
        private readonly AuthorizationServer<DevClient, DevUser> server;
        private readonly MemoryUserService<DevUser> users = new();
        private readonly OpaqueTokenGenerator<DevClient, DevUser> opaque = new();
        internal DevState(DevConfig config, TimeProvider clock, Uri issuer)
        {
            this.config = config;
            this.issuer = issuer;
            this.clock = clock;
            var clients = new MemoryClientService<DevClient, DevUser>(users);
            foreach (var user in config.Users.Values) users.Register(user, user.Username, user.Password);
            foreach (var client in config.Clients.Values) clients.Register(client, client.Secret, client.Owner);
            var codes = new MemoryAuthorizationCodeService<DevClient, DevUser>(clients, users, clock);
            var tokens = new MemoryTokenStore<DevClient, DevUser>(clients, users, clock, codes);
            var policy = new DefaultTokenPolicy<DevClient, DevUser>(clock, config.Lifetime);
            bool refresh = config.Grants.Contains("refresh_token");
            server = new(new()
            {
                Resolve = (request, _) => Task.FromResult(new AuthorizationServices<DevClient, DevUser>
                {
                    Clients = clients,
                    Users = users,
                    Tokens = tokens,
                    Codes = codes,
                    Policy = policy,
                    Generator = this,
                    Issuer = issuer,
                    SigningKeys = config.Keys,
                    AuthenticateUserAsync = LoginAsync,
                    HandleConsentAsync = (details, login, scope, _) => Task.FromResult(Consent(request, details, login, scope))
                }),
                Clock = clock,
                RequireOidc = true,
                ScopesSupported = config.Scopes,
                ClaimsSupported = [.. config.Users.Values.SelectMany(user => user.Claims.Select(pair => pair.Key)).Prepend("sub").Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)],
                AuthorizationCode = config.Grants.Contains("authorization_code") ? new() { RequirePkce = config.PkceRequired, AllowRefreshToken = refresh } : null,
                ClientCredentials = config.Grants.Contains("client_credentials") ? new() : null,
                Password = config.Grants.Contains("password") ? new() { AllowRefreshToken = refresh } : null,
                RefreshToken = refresh ? new() : null,
                EndSessionAsync = (context, _) => Task.FromResult(End(context.Request)),
                UserClaimsAsync = (user, scope, _, _) => Task.FromResult(Claims(user, scope))
            });
        }

        private static JsonObject Claims(DevUser user, Scope? scope)
        {
            var claims = new JsonObject();
            foreach (var (key, value) in user.Claims)
            {
                var required = key switch
                {
                    "name" or "family_name" or "given_name" or "middle_name" or "nickname" or "preferred_username" or "profile" or "picture" or "website" or "gender" or "birthdate" or "zoneinfo" or "locale" or "updated_at" => "profile",
                    "email" or "email_verified" => "email",
                    "address" => "address",
                    "phone_number" or "phone_number_verified" => "phone",
                    _ => null
                };
                if (required == null || scope?.Tokens.Contains(required, StringComparer.Ordinal) == true) claims[key] = value?.DeepClone();
            }
            return claims;
        }
        public Task<Secret> GenerateAccessTokenAsync(AccessTokenRequest<DevClient, DevUser> request, CancellationToken cancellationToken = default) =>
            new JwtTokenGenerator<DevClient, DevUser>(new() { Issuer = issuer, SigningKeys = config.Keys, Clock = clock, Lifetime = config.Lifetime, Audience = request.Client.Audience ?? request.Client.Id }).GenerateAccessTokenAsync(request, cancellationToken);
        public Task<Secret> GenerateRefreshTokenAsync(RefreshTokenRequest<DevClient, DevUser> request, CancellationToken cancellationToken = default) => opaque.GenerateRefreshTokenAsync(request, cancellationToken);

        [System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA2000", Justification = "The dispatcher disposes the returned HTTP response.")]
        internal async Task<HttpResponseMessage> HandleAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var path = request.RequestUri!.AbsolutePath;
            try
            {
                return path switch
                {
                    "/.well-known/openid-configuration" => await server.HandleOidcMetadataRequestAsync(request, ct).ConfigureAwait(false),
                    "/.well-known/oauth-authorization-server" => await server.HandleMetadataRequestAsync(request, ct).ConfigureAwait(false),
                    "/jwks" => await server.HandleJwksRequestAsync(request, ct).ConfigureAwait(false),
                    "/token" => await server.HandleTokenRequestAsync(request, ct).ConfigureAwait(false),
                    "/revoke" => await server.HandleRevocationRequestAsync(request, ct).ConfigureAwait(false),
                    "/introspect" => await server.HandleIntrospectionRequestAsync(request, ct).ConfigureAwait(false),
                    "/userinfo" => await server.HandleUserInfoRequestAsync(request, ct).ConfigureAwait(false),
                    "/authorize" => await server.HandleAuthorizeRequestAsync(request, ct).ConfigureAwait(false),
                    "/logout" or "/end_session" => await server.HandleEndSessionRequestAsync(request, ct).ConfigureAwait(false),
                    "/login" or "/consent" => await FormAsync(request, ct).ConfigureAwait(false),
                    "/__admin/tokens" or "/__admin/session" or "/__admin/state" => await AdminAsync(request, ct).ConfigureAwait(false),
                    "/" => Html("<h1>Development identity provider</h1><a href='/login'>Sign in</a><p>Users: " + WebUtility.HtmlEncode(string.Join(", ", config.Users.Keys)) + "</p><p>Clients: " + WebUtility.HtmlEncode(string.Join(", ", config.Clients.Keys)) + "</p>"),
                    _ => new(HttpStatusCode.NotFound)
                };
            }
            catch (Exception ex) when (ex is ArgumentException or FormatException or System.Text.Json.JsonException or InvalidOperationException)
            {
                return new(HttpStatusCode.BadRequest);
            }
        }
    }
}
