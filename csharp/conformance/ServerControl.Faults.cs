using System.Text.Json.Nodes;
using Udibo.OAuth2;
using Udibo.OAuth2.Testing;

internal sealed partial class ServerControl
{
    private static Action Fault(JsonNode? spec)
    {
        if (spec == null) return static () => { };
        Check(spec.AsObject(), "after", "times", "plain", "error", "status", "headers");
        var headers = spec["headers"]?.AsObject().Select(x => new KeyValuePair<string, string>(x.Key, (string)x.Value!)).ToArray();
        var after = (int?)spec["after"] ?? 0;
        var times = (int?)spec["times"] ?? int.MaxValue;
        var plain = (bool?)spec["plain"] == true;
        var code = plain ? default : ErrorCode.Parse((string)spec["error"]!);
        if (!plain && new OAuth2Exception(code).Status / 100 != (int)spec["status"]! / 100) throw new FormatException("Unsupported fault status");
        long calls = 0;
        return () =>
        {
            var n = Interlocked.Increment(ref calls) - 1;
            if (n < after || n - after >= times) return;
            if (plain) throw new InvalidOperationException("harness fault");
            throw new OAuth2Exception(code, new() { Message = "harness fault", Headers = headers });
        };
    }
    private sealed class FaultPolicy(ITokenPolicy<Client, User> inner, Action fault) : ITokenPolicy<Client, User>
    {
        public Task<ScopeDecision> AcceptedScopeAsync(Client client, User? user, Scope? scope, CancellationToken cancellationToken = default)
        {
            fault();
            return inner.AcceptedScopeAsync(client, user, scope, cancellationToken);
        }
        public Task<DateTimeOffset?> AccessTokenExpiresAtAsync(Client client, User? user, Scope? scope, CancellationToken cancellationToken = default) =>
            inner.AccessTokenExpiresAtAsync(client, user, scope, cancellationToken);
        public Task<DateTimeOffset?> RefreshTokenExpiresAtAsync(Client client, User user, Scope? scope, CancellationToken cancellationToken = default) =>
            inner.RefreshTokenExpiresAtAsync(client, user, scope, cancellationToken);
        public Task<DateTimeOffset?> RefreshTokenFamilyExpiresAtAsync(Client client, User? user, DateTimeOffset familyCreatedAt, Scope? scope, CancellationToken cancellationToken = default) =>
            inner.RefreshTokenFamilyExpiresAtAsync(client, user, familyCreatedAt, scope, cancellationToken);
    }
    private sealed class FaultClients(MemoryClientService<Client, User> inner, Action fault) : IClientService<Client, User>
    {
        public Task<Client?> GetAsync(string id, CancellationToken cancellationToken = default)
        {
            fault();
            return inner.GetAsync(id, cancellationToken);
        }
        public Task<Client?> GetAuthenticatedAsync(string id, string? secret, CancellationToken cancellationToken = default)
        {
            fault();
            return inner.GetAuthenticatedAsync(id, secret, cancellationToken);
        }
        public Task<User?> GetUserAsync(Client client, CancellationToken cancellationToken = default)
        {
            return inner.GetUserAsync(client, cancellationToken);
        }
    }
    private sealed class DroppingCodes(MemoryAuthorizationCodeService<Client, User> inner) : IAuthorizationCodeService<Client, User>
    {
        public Task<Secret> GenerateCodeAsync(Client client, User user, Scope? scope = null, CancellationToken cancellationToken = default) => inner.GenerateCodeAsync(client, user, scope, cancellationToken);
        public Task<DateTimeOffset> ExpiresAtAsync(Client client, User user, Scope? scope = null, CancellationToken cancellationToken = default) => inner.ExpiresAtAsync(client, user, scope, cancellationToken);
        public Task<AuthorizationCode<Client, User>> SaveAsync(AuthorizationCode<Client, User> code, CancellationToken cancellationToken = default) =>
            inner.SaveAsync(new(code.Code, code.ExpiresAt, code.Client, code.User)
            {
                Nonce = code.Nonce,
                Challenge = code.Challenge,
                ChallengeMethod = code.ChallengeMethod,
                Scope = code.Scope,
                AuthenticationContext = code.AuthenticationContext,
                RedirectUri = code.RedirectUri,
                Resource = code.Resource
            }, cancellationToken);
        public Task<AuthorizationCode<Client, User>?> GetAsync(string code, CancellationToken cancellationToken = default) => inner.GetAsync(code, cancellationToken);
        public Task<bool> RevokeAsync(string code, CancellationToken cancellationToken = default) => inner.RevokeAsync(code, cancellationToken);
    }
    private sealed class FaultTokens(MemoryTokenStore<Client, User> inner, Action fault, bool dropActor) : IDeviceCodeTokenStore<Client, User>, IRefreshTokenStore<Client, User>, IAuthorizationCodeTokenStore<Client, User>
    {
        public Task<RefreshToken<Client, User>?> RotateAsync(RefreshToken<Client, User> current, RefreshToken<Client, User> successor, CancellationToken cancellationToken = default) => inner.RotateAsync(current, successor, cancellationToken);
        public Task<bool> HasLiveRefreshTokenAsync(string familyId, CancellationToken cancellationToken = default) => inner.HasLiveRefreshTokenAsync(familyId, cancellationToken);
        public Task<bool> IsWithinReplayGraceAsync(RefreshToken<Client, User> tombstone, TimeSpan grace, CancellationToken cancellationToken = default) => inner.IsWithinReplayGraceAsync(tombstone, grace, cancellationToken);
        public Task<CodeExchangeOutcome<Client, User>> ExchangeDeviceCodeAsync(string deviceCode, DeviceAuthorization<Client, User> authorization, IssuedToken<Client, User> token, CancellationToken cancellationToken = default) => inner.ExchangeDeviceCodeAsync(deviceCode, authorization, token, cancellationToken);
        public Task<CodeExchangeOutcome<Client, User>> ExchangeCodeAsync(string code, AuthorizationCode<Client, User> authorizationCode, IssuedToken<Client, User> token, CancellationToken cancellationToken = default) => inner.ExchangeCodeAsync(code, authorizationCode, token, cancellationToken);
        public Task<bool> RevokeCodeAsync(string code, Client? client, string? codeVerifierHash, CancellationToken cancellationToken = default) => inner.RevokeCodeAsync(code, client, codeVerifierHash, cancellationToken);
        public async Task<Token<Client, User>?> GetTokenAsync(string accessToken, CancellationToken cancellationToken = default)
        {
            fault();
            var token = await inner.GetTokenAsync(accessToken, cancellationToken).ConfigureAwait(false);
            if (!dropActor || token?.Actor == null) return token;
            return new(token.AccessToken, token.Client, token.User)
            {
                Scope = token.Scope,
                Resource = token.Resource,
                AccessTokenExpiresAt = token.AccessTokenExpiresAt,
                Code = token.Code,
                CodeVerifierHash = token.CodeVerifierHash,
                AuthenticationContext = token.AuthenticationContext,
                Confirmation = token.Confirmation
            };
        }
        public Task<RefreshToken<Client, User>?> GetRefreshTokenAsync(string refreshToken, CancellationToken cancellationToken = default)
        {
            fault();
            return inner.GetRefreshTokenAsync(refreshToken, cancellationToken);
        }
        public Task<Token<Client, User>> SaveAsync(Token<Client, User> token, CancellationToken cancellationToken = default)
        {
            return inner.SaveAsync(token, cancellationToken);
        }
        public Task<RefreshToken<Client, User>> SaveRefreshTokenAsync(RefreshToken<Client, User> token, CancellationToken cancellationToken = default)
        {
            return inner.SaveRefreshTokenAsync(token, cancellationToken);
        }
        public Task<bool> RevokeAsync(string value, TokenTypeHint tokenType, CancellationToken cancellationToken = default)
        {
            return inner.RevokeAsync(value, tokenType, cancellationToken);
        }
        public Task<RefreshToken<Client, User>?> GetRevokedRefreshTokenAsync(string refreshToken, CancellationToken cancellationToken = default)
        {
            fault();
            return inner.GetRevokedRefreshTokenAsync(refreshToken, cancellationToken);
        }
        public Task<bool> RevokeFamilyAsync(string familyId, CancellationToken cancellationToken = default)
        {
            return inner.RevokeFamilyAsync(familyId, cancellationToken);
        }
        public Task<bool> RevokeByUserAsync(string userId, CancellationToken cancellationToken = default)
        {
            return inner.RevokeByUserAsync(userId, cancellationToken);
        }
    }
}
