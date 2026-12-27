using System.Security.Cryptography;
using System.Text;

namespace Udibo.OAuth2;

/// <summary>Options for authorization code issuance and atomic redemption.</summary>
/// <example><code>
/// static bool Enabled(AuthorizationServerOptions&lt;IClient, IUser&gt; options) =&gt; options.AuthorizationCode is not null;
/// </code></example>
public sealed class AuthorizationCodeGrant
{
    /// <summary>Check registered client credentials. Disabling this for legacy integrations applies to every client of this grant.
    /// With a nonempty verifier the server then ignores any presented client secret and records method none.</summary>
    public bool RequireClientAuthentication { get; init; } = true;
    /// <summary>The complete registry of verifier transformations, keyed by exact name. Defaults to S256 only.</summary>
    public IReadOnlyDictionary<string, Func<Secret, CancellationToken, Task<string>>> ChallengeMethods
    {
        get => methods;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            var copy = new Dictionary<string, Func<Secret, CancellationToken, Task<string>>>(StringComparer.Ordinal);
            foreach (var pair in value)
            {
                if (string.IsNullOrEmpty(pair.Key) || pair.Key.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.')) || pair.Value == null)
                    throw new ArgumentException("Invalid challenge method.", nameof(value));
                copy.Add(pair.Key, pair.Value);
            }
            methods = new System.Collections.ObjectModel.ReadOnlyDictionary<string, Func<Secret, CancellationToken, Task<string>>>(copy);
        }
    }
    private readonly IReadOnlyDictionary<string, Func<Secret, CancellationToken, Task<string>>> methods = new System.Collections.ObjectModel.ReadOnlyDictionary<string, Func<Secret, CancellationToken, Task<string>>>(
        new Dictionary<string, Func<Secret, CancellationToken, Task<string>>>(StringComparer.Ordinal) { ["S256"] = static (value, _) => Task.FromResult(Pkce.Challenge(value)) });

    /// <summary>Require PKCE for every client. Disabling this permits only confidential OpenID Connect clients checking a nonce to omit PKCE.</summary>
    public bool RequirePkce { get; init; } = true;
    /// <summary>Permit refresh issuance for non-delegated resource owners.</summary>
    public bool AllowRefreshToken { get; init; } = true;
}

public sealed partial class AuthorizationServer<TClient, TUser>
{
    private static string Digest(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    private static OAuth2Exception InvalidGrant(string message) => new(ErrorCode.InvalidGrant, new() { Message = message });

    // A store cannot choose the public answer to a lookup or replay refusal.
    // Keep generation, preparation and exchange outside this boundary.
    private static OAuth2Exception LookupFailure(OAuth2Exception error) =>
        error.Status < 500 ? new(ErrorCode.InvalidGrant) : new(ErrorCode.ServerError, new() { Cause = error });

    private Task<IssuedToken<TClient, TUser>> GenerateUserTokenAsync(AuthorizationServices<TClient, TUser> services,
        AccessTokenRequest<TClient, TUser> request, bool allowRefresh, RefreshToken<TClient, TUser>? ancestor, Secret? code, string? verifier, CancellationToken cancellationToken, string? exchangedFrom = null)
        => GenerateAsync(services.Policy, services.Generator, request, options.Clock, options.MaxAccessTokenBytes, allowRefresh, ancestor, code, verifier, cancellationToken, exchangedFrom);

    internal static async Task<IssuedToken<TClient, TUser>> GenerateAsync(ITokenPolicy<TClient, TUser> policy,
        ITokenGenerator<TClient, TUser> generator, AccessTokenRequest<TClient, TUser> request, TimeProvider clock, int maxAccessTokenBytes,
        bool allowRefresh, RefreshToken<TClient, TUser>? ancestor, Secret? code, string? verifier, CancellationToken cancellationToken, string? exchangedFrom = null)
    {
        var client = request.Client;
        var user = request.User;
        var context = user == null ? null : request.AuthenticationContext;
        var scope = request.Scope;
        var refreshScope = ancestor == null ? scope : ancestor.RefreshScope ?? ancestor.Token.Scope;
        _ = Subjects.Resolve(client, user);
        var accessExpiry = await policy.AccessTokenExpiresAtAsync(client, user, scope, cancellationToken).ConfigureAwait(false);
        if (request.ExpiresAt is { } limit && (accessExpiry == null || accessExpiry > limit)) accessExpiry = limit;
        Secret? refresh = null;
        DateTimeOffset? refreshExpiry = null, anchor = null;
        if (allowRefresh && user != null && request.Extensions.Actor == null)
        {
            anchor = ancestor?.FamilyCreatedAt ?? clock.GetUtcNow();
            refreshExpiry = await policy.RefreshTokenExpiresAtAsync(client, user, refreshScope, cancellationToken).ConfigureAwait(false);
            var ceiling = await policy.RefreshTokenFamilyExpiresAtAsync(client, user, anchor.Value, refreshScope, cancellationToken).ConfigureAwait(false);
            if (ancestor?.FamilyCreatedAt != null && await policy.RefreshTokenFamilyExpiresAtAsync(client, user, clock.GetUtcNow(), refreshScope, cancellationToken).ConfigureAwait(false) is { } candidate &&
                (ceiling == null || candidate < ceiling)) ceiling = candidate;
            if (ceiling is { } cap)
            {
                if (ancestor != null && Expiry.IsExpired(clock, cap)) throw InvalidGrant("refresh_token family expired");
                accessExpiry = Grants.CapAtFamilyExpiry(accessExpiry, cap);
                refreshExpiry = Grants.CapAtFamilyExpiry(refreshExpiry, cap);
            }
            if (request.ExpiresAt is { } end) refreshExpiry = Grants.CapAtFamilyExpiry(refreshExpiry, end);
            refresh = await generator.GenerateRefreshTokenAsync(new(client, user, refreshScope), cancellationToken).ConfigureAwait(false);
            if (refresh.Expose().Length == 0) throw new OAuth2Exception(ErrorCode.ServerError);
        }
        var access = await generator.GenerateAccessTokenAsync(new(client, user)
        {
            Scope = scope,
            AuthenticationContext = context,
            Resource = request.Resource,
            Extensions = request.Extensions,
            ExpiresAt = accessExpiry
        }, cancellationToken).ConfigureAwait(false);
        if (access.Expose().Length == 0 || Encoding.UTF8.GetByteCount(access.Expose()) > maxAccessTokenBytes)
            throw new OAuth2Exception(ErrorCode.ServerError);
        var token = new Token<TClient, TUser>(access, client, user)
        {
            Scope = scope,
            Resource = request.Resource,
            Confirmation = request.Extensions.Confirmation,
            Actor = request.Extensions.Actor,
            AccessTokenExpiresAt = accessExpiry,
            AuthenticationContext = context,
            Code = code,
            ExchangedFrom = exchangedFrom,
            CodeVerifierHash = verifier == null ? null : Digest(verifier),

        };
        if (refresh is null) return new IssuedToken<TClient, TUser>.Access(token);
        return new IssuedToken<TClient, TUser>.WithRefresh(new(token, refresh) { FamilyId = ancestor?.FamilyId ?? Guid.NewGuid().ToString("D"), FamilyCreatedAt = anchor, RefreshScope = refreshScope == scope ? null : refreshScope, RefreshTokenExpiresAt = refreshExpiry });
    }

    private static async Task CheckCodeAsync(AuthorizationCode<TClient, TUser> code, TClient client, string? verifier, string? redirect, AuthorizationCodeGrant grant, CancellationToken cancellationToken)
    {
        if (verifier != null)
        {
            if (!Pkce.IsValidVerifier(verifier)) throw Invalid("code_verifier must be 43-128 characters using [A-Z] / [a-z] / [0-9] / - / . / _ / ~");
            if (string.IsNullOrEmpty(code.Challenge)) throw InvalidGrant("code_verifier verification failed");
            if (!grant.ChallengeMethods.TryGetValue(code.ChallengeMethod ?? "S256", out var transform)) throw new OAuth2Exception(ErrorCode.ServerError);
            var actual = await transform(new(verifier), cancellationToken).ConfigureAwait(false);
            if (string.IsNullOrEmpty(actual) || actual == Secret.Placeholder || !new Secret(actual).MatchesPresented(code.Challenge)) throw InvalidGrant("code_verifier verification failed");
        }
        else if (code.Challenge != null) throw Invalid("code_verifier required");
        else if (grant.RequirePkce) throw Invalid("PKCE is required for this grant");
        if (code.Client.Id != client.Id) throw InvalidGrant("code was issued to another client");
        if (code.RedirectUri != null && redirect == null) throw InvalidGrant("redirect_uri parameter required");
        if (code.RedirectUri != redirect) throw InvalidGrant(code.RedirectUri == null ? "did not expect redirect_uri parameter" : "incorrect redirect_uri");
    }

    private async Task<HttpResponseMessage> ExchangeCodeAsync(AuthorizationServices<TClient, TUser> services, AuthenticatedClient<TClient> caller,
        IReadOnlyList<KeyValuePair<string, string>> form, TokenConfirmation? binding, CancellationToken cancellationToken)
    {
        var value = Single(form, "code") ?? throw Invalid("code parameter required");
        if (value.Length == 0 || value == Secret.Placeholder) throw InvalidGrant("invalid code");
        var verifier = Single(form, "code_verifier");
        var grant = options.AuthorizationCode!;
        var store = (IAuthorizationCodeTokenStore<TClient, TUser>)services.Tokens;
        var codes = services.Codes!;
        var client = caller.Client;

        [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "A notification cannot undo revocation.")]
        async Task<OAuth2Exception> ReplayAsync(string reason)
        {
            if (caller.Method == ClientAuthenticationMethod.None && verifier == null) return InvalidGrant(reason);
            var hash = caller.Method == ClientAuthenticationMethod.None ? Digest(verifier!) : null;
            try
            {
                if (!await store.RevokeCodeAsync(value, client, hash, cancellationToken).ConfigureAwait(false)) return InvalidGrant(reason);
            }
            catch (OAuth2Exception error) { throw LookupFailure(error); }
            if (services.OnCodeReuseAsync != null)
            {
                try { await services.OnCodeReuseAsync(Digest(value), client, cancellationToken).ConfigureAwait(false); }
                catch (Exception e) { cancellationToken.ThrowIfCancellationRequested(); options.Report(LogFailure, e); }
            }
            return InvalidGrant("code already used");
        }

        [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Preserve the original refusal on cleanup failure.")]
        async Task ConsumeAsync()
        {
            try { if (!await codes.RevokeAsync(value, cancellationToken).ConfigureAwait(false)) await ReplayAsync("code already used").ConfigureAwait(false); }
            catch (Exception error) { cancellationToken.ThrowIfCancellationRequested(); options.Report(LogFailure, error); }
        }

        AuthorizationCode<TClient, TUser>? code;
        try { code = await codes.GetAsync(value, cancellationToken).ConfigureAwait(false); }
        catch (OAuth2Exception error) { throw LookupFailure(error); }
        if (code == null) throw await ReplayAsync("invalid code").ConfigureAwait(false);
        if (!code.Code.MatchesPresented(value) || Expiry.IsExpired(options.Clock, code.ExpiresAt)) throw InvalidGrant("invalid code");
        IssuedToken<TClient, TUser> issued;
        try
        {
            await CheckCodeAsync(code, client, verifier, Single(form, "redirect_uri"), grant, cancellationToken).ConfigureAwait(false);
            if (code.Challenge == null && (caller.Method == ClientAuthenticationMethod.None ||
                string.IsNullOrEmpty(code.Nonce) || code.Scope?.Tokens.Contains("openid") != true))
                throw InvalidGrant("invalid code");
            if (code.DpopJkt != null && code.DpopJkt != binding?.Jkt)
                throw InvalidGrant("authorization code requires a matching DPoP proof");
            if (services.AcceptResourceAsync != null)
            {
                var resources = form.Where(p => p.Key == "resource").ToArray();
                if (resources.Length > 1 || resources.Length == 1 && ResourceIndicator.Parse(resources[0].Value) != code.Resource)
                    throw new OAuth2Exception(ErrorCode.InvalidTarget, new() { Message = "invalid resource" });
            }
            issued = await GenerateUserTokenAsync(services, new(client, code.User)
            {
                Scope = code.Scope,
                Resource = code.Resource,
                Extensions = new(code.Actor, binding),
                AuthenticationContext = code.AuthenticationContext
            }, grant.AllowRefreshToken, null, code.Code, verifier, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            cancellationToken.ThrowIfCancellationRequested();
            await ConsumeAsync().ConfigureAwait(false);
            throw;
        }
        var before = Basis(issued.Token);
        var id = await PrepareAsync(services, issued.Token, code.Nonce, false, cancellationToken).ConfigureAwait(false);
        if (code.Challenge == null && id is null) throw InvalidGrant("invalid code");
        if (before != Basis(issued.Token)) throw new OAuth2Exception(ErrorCode.ServerError);
        cancellationToken.ThrowIfCancellationRequested();
        CodeExchangeOutcome<TClient, TUser> result;
        try { result = await store.ExchangeCodeAsync(value, code, issued, cancellationToken).ConfigureAwait(false); }
        catch (OAuth2Exception e) when (e.Status < 500) { result = new CodeExchangeOutcome<TClient, TUser>.Refused(e); }
        switch (result)
        {
            case CodeExchangeOutcome<TClient, TUser>.Claimed: throw await ReplayAsync("code already used").ConfigureAwait(false);
            case CodeExchangeOutcome<TClient, TUser>.Refused refusal:
                if (refusal.Error.Status < 500) await ConsumeAsync().ConfigureAwait(false);
                throw refusal.Error;
            case CodeExchangeOutcome<TClient, TUser>.Exchanged success:
                var saved = success.Token;
                await ClientCredentialsGrant.VerifySavedAsync(store, issued, saved, options, cancellationToken, replayCanRevoke: true).ConfigureAwait(false);
                if (before != Basis(saved.Token))
                {
                    id = await PrepareAsync(services, saved.Token, code.Nonce, false, cancellationToken).ConfigureAwait(false);
                    if (code.Challenge == null && id is null) throw new OAuth2Exception(ErrorCode.ServerError);
                }
                return TokenResponse(saved, id);
            default: throw new OAuth2Exception(ErrorCode.ServerError);
        }
    }

    private static (string Client, string? User, Scope? Scope, ActorClaim? Actor, AuthenticationContext? Context) Basis(Token<TClient, TUser> token) =>
        (token.Client.Id, token.User?.Id, token.Scope, token.Actor, token.AuthenticationContext);

    private async Task<Secret?> PrepareAsync(AuthorizationServices<TClient, TUser> services, Token<TClient, TUser> token, string? nonce, bool refresh, CancellationToken cancellationToken)
    {
        if (services.PrepareIdTokenAsync == null && services.SigningKeys == null || services.Issuer == null || token.User == null || token.Scope?.Tokens.Contains("openid") != true) return null;
        var snapshot = new Token<TClient, TUser>(token.AccessToken, token.Client, token.User)
        {
            Scope = token.Scope,
            Actor = token.Actor,
            Nonce = nonce,
            AuthenticationContext = token.AuthenticationContext,
            Resource = token.Resource,
            Confirmation = token.Confirmation,
            AccessTokenExpiresAt = token.AccessTokenExpiresAt
        };
        var id = services.SigningKeys is { } keys ? await SignIdAsync(keys, services.Issuer, snapshot, cancellationToken).ConfigureAwait(false) :
            await services.PrepareIdTokenAsync!(snapshot, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        if (id is not null)
        {
            if (id.Expose().Length == 0) throw new OAuth2Exception(ErrorCode.ServerError);
            if (Encoding.UTF8.GetByteCount(id.Expose()) > options.MaxIdTokenBytes)
            {
                if (!refresh) throw new OAuth2Exception(ErrorCode.ServerError);
                options.Report(LogFailure, new InvalidOperationException("Oversize ID token omitted during refresh."));
                return null;
            }
        }
        return id;
    }
}
