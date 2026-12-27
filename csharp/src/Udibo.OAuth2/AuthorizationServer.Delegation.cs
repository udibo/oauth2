using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;

namespace Udibo.OAuth2;

/// <summary>RFC 8693 token type identifiers.</summary>
/// <example><code>
/// static bool AccessTokenRequested(string type) =&gt; type == TokenExchangeTypes.AccessToken;
/// </code></example>
public static class TokenExchangeTypes
{
    /// <summary>OAuth access token.</summary>
    public const string AccessToken = "urn:ietf:params:oauth:token-type:access_token";
}

/// <summary>RFC 8693 delegation settings. By default only authenticated clients registered for exchange can act.</summary>
/// <example><code>
/// static bool Enabled(AuthorizationServerOptions&lt;IClient, IUser&gt; options) =&gt; options.TokenExchange is not null;
/// </code></example>
public sealed class TokenExchangeGrant<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Allow target selection through the resource policy. Otherwise inherit the subject resource.</summary>
    public bool ResourceIndicators { get; init; }
    /// <summary>Maximum delegation depth, including the new actor.</summary>
    public int MaxActorDepth { get; init => field = value is >= 1 and <= ActorClaim.MaxDepth ? value : throw new ArgumentOutOfRangeException(nameof(value)); } = 4;
    /// <summary>Allow a missing exp only on a verified signed subject with this exact nonblank issuer. A supplied exp is always checked.</summary>
    public string? AllowMissingSubjectExpiryForIssuer { get; init; }
    /// <summary>Explicitly permit a caller without client authentication.</summary>
    public Func<TClient, CancellationToken, Task<bool>>? AllowPublicClientAsync { get; init; }
    /// <summary>Restrict delegation further after validating any may_act claim.</summary>
    public Func<TokenExchangeContext<TClient, TUser>, CancellationToken, Task<bool>>? MayActAsync { get; init; }
    /// <summary>Omit the new actor for explicitly approved impersonation, preserving prior actors.</summary>
    public Func<TokenExchangeContext<TClient, TUser>, CancellationToken, Task<bool>>? ImpersonationAsync { get; init; }
    /// <summary>Observe issuance and refusal. Audit failures cannot change the outcome.</summary>
    public Func<TokenExchangeEvent<TClient, TUser>, CancellationToken, Task>? OnExchangeAsync { get; init; }
}

/// <summary>Validated delegation inputs. Treat both token records as confidential.</summary>
/// <example><code>
/// static string RequestingClient(TokenExchangeContext&lt;IClient, IUser&gt; context) =&gt; context.Client.Id;
/// </code></example>
public sealed class TokenExchangeContext<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    internal TokenExchangeContext() { }
    /// <summary>Calling application.</summary>
    public required TClient Client { get; init; }
    /// <summary>Subject access token.</summary>
    public required Token<TClient, TUser> Subject { get; init; }
    /// <summary>Optional proof of the actor's identity.</summary>
    public Token<TClient, TUser>? ActorToken { get; init; }
    /// <summary>Proposed delegation chain.</summary>
    public required ActorClaim Actor { get; init; }
    /// <summary>Attenuated permissions.</summary>
    public Scope? Scope { get; init; }
    /// <summary>Validated target.</summary>
    public string? Resource { get; init; }
}

/// <summary>Audit record for an attempted exchange. Contains no raw token fields.</summary>
/// <example><code>
/// static string? SubjectClient(TokenExchangeEvent&lt;IClient, IUser&gt; exchange) =&gt; exchange.SubjectClientId;
/// </code></example>
public sealed class TokenExchangeEvent<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    internal TokenExchangeEvent(TClient client) => Client = client;
    /// <summary>Calling application.</summary>
    public TClient Client { get; }
    /// <summary>Whether the exchange committed successfully.</summary>
    public bool Issued { get; internal set; }
    /// <summary>Subject account, if resolved.</summary>
    public TUser? User { get; internal set; }
    /// <summary>Client that obtained the subject credential.</summary>
    public string? SubjectClientId { get; internal set; }
    /// <summary>Delegation chain reached before the decision.</summary>
    public ActorClaim? Actor { get; internal set; }
    /// <summary>Accepted permissions.</summary>
    public Scope? Scope { get; internal set; }
    /// <summary>Accepted resource.</summary>
    public string? Resource { get; internal set; }
    /// <summary>SHA-256 digest of the parent credential.</summary>
    public string? ExchangedFrom { get; internal set; }
    /// <summary>Issued deadline.</summary>
    public DateTimeOffset? ExpiresAt { get; internal set; }
    /// <summary>Private refusal diagnostic. Never send this directly to a client or log.</summary>
    public Exception? Error { get; internal set; }
}

public sealed partial class AuthorizationServer<TClient, TUser>
{
    private const string AccessType = TokenExchangeTypes.AccessToken;
    private static readonly string[] ExchangeParameters = ["subject_token", "subject_token_type", "actor_token", "actor_token_type", "requested_token_type", "scope"];
    private static readonly Action<ILogger, string, Exception?> AuditFailure = LoggerMessage.Define<string>(LogLevel.Error, new EventId(4, "ExchangeAuditFailure"), "Token exchange audit failed with {ErrorType}");

    private async Task<HttpResponseMessage> DelegateAsync(AuthorizationServices<TClient, TUser> services, TClient client, IReadOnlyList<KeyValuePair<string, string>> form, Scope? requested, TokenConfirmation? binding, CancellationToken cancellationToken)
    {
        var entry = new TokenExchangeEvent<TClient, TUser>(client);
        try
        {
            var saved = await IssueDelegationAsync(services, entry, form, requested, binding, cancellationToken).ConfigureAwait(false);
            entry.ExpiresAt = saved.Token.AccessTokenExpiresAt;
            entry.Issued = true;
            return TokenResponse(saved, issuedType: AccessType);
        }
        catch (Exception error) { entry.Error = error; throw; }
        finally
        {
            if (options.TokenExchange!.OnExchangeAsync is { } audit)
            {
                try { await audit(entry, cancellationToken).ConfigureAwait(false); }
                catch (Exception error) when (error is not OperationCanceledException canceled || !cancellationToken.IsCancellationRequested || canceled.CancellationToken != cancellationToken) { options.Report(AuditFailure, error); }
            }
        }
    }
    private async Task<IssuedToken<TClient, TUser>> IssueDelegationAsync(AuthorizationServices<TClient, TUser> services, TokenExchangeEvent<TClient, TUser> entry, IReadOnlyList<KeyValuePair<string, string>> form, Scope? requested, TokenConfirmation? binding, CancellationToken cancellationToken)
    {
        var grant = options.TokenExchange!;
        var client = entry.Client;
        string? Field(string name) => Single(form, name) switch { "" => throw Invalid("invalid " + name), var text => text };
        var raw = Field("subject_token");
        var type = Field("subject_token_type");
        if (raw == null || type == null) throw Invalid("subject_token and subject_token_type are required");
        if (type != AccessType) throw Invalid("unsupported subject_token_type");
        var second = Field("actor_token");
        var actorType = Field("actor_token_type");
        if ((second == null) != (actorType == null)) throw Invalid("actor_token and actor_token_type must be sent together");
        if (actorType is not (null or AccessType)) throw Invalid("unsupported actor_token_type");
        if (Field("requested_token_type") is not (null or AccessType)) throw Invalid("unsupported requested_token_type");
        string? Target(string name)
        {
            string? found = null;
            foreach (var pair in form)
                if (pair.Key == name) found = found == null ? ResourceIndicator.Parse(pair.Value) : throw new OAuth2Exception(ErrorCode.InvalidTarget, new() { Message = "invalid resource" });
            return found;
        }
        var resource = Target("resource");
        var audience = Target("audience");
        if (resource != null && audience != null && resource != audience) throw new OAuth2Exception(ErrorCode.InvalidTarget, new() { Message = "resource and audience disagree" });
        resource ??= audience;
        async Task<Token<TClient, TUser>> ActiveAsync(string value)
        {
            var token = value == Secret.Placeholder ? null : await services.Tokens.GetTokenAsync(value, cancellationToken).ConfigureAwait(false);
            if (token == null || !token.AccessToken.MatchesPresented(value) || Expiry.IsExpired(options.Clock, token.AccessTokenExpiresAt)) throw Invalid("invalid token exchange");
            return token;
        }
        void Proof(Token<TClient, TUser> token)
        {
            if (token.Confirmation != null && token.Confirmation != binding) throw Invalid("invalid token exchange");
        }
        var subject = await ActiveAsync(raw).ConfigureAwait(false);
        entry.SubjectClientId = subject.Client.Id;
        entry.ExchangedFrom = Digest(raw);
        entry.User = subject.User ?? throw Invalid("invalid token exchange");
        Proof(subject);
        Token<TClient, TUser>? other = null;
        if (second != null)
        {
            other = await ActiveAsync(second).ConfigureAwait(false);
            if (other.Client.Id != client.Id) throw Invalid("invalid token exchange");
            if (other.Actor != null || other.ExchangedFrom != null) throw Invalid("invalid token exchange");
            Proof(other);
        }
        var depth = 1;
        for (var link = subject.Actor; link != null; link = link.Act)
            if (++depth > grant.MaxActorDepth) throw Invalid("invalid token exchange");
        var actor = new ActorClaim(other == null ? client.Id : Subjects.Resolve(other.Client, other.User), client.Id, subject.Actor);
        entry.Actor = actor;
        void Constrain(Scope? value)
        {
            if (value is { Tokens.Count: > 0 } && (subject.Scope?.Contains(value) != true || other != null && other.Scope?.Contains(value) != true))
                throw new OAuth2Exception(ErrorCode.InvalidScope, new() { Message = "invalid scope" });
        }
        requested ??= subject.Scope;
        Constrain(requested);
        var scope = await services.Policy.AcceptedScopeAsync(client, subject.User, requested, cancellationToken).ConfigureAwait(false) switch
        {
            ScopeDecision.Accept => requested,
            ScopeDecision.Grant accepted => accepted.Scope,
            _ => throw new OAuth2Exception(ErrorCode.InvalidScope, new() { Message = requested == null ? "scope required" : "invalid scope" })
        };
        Constrain(scope);
        entry.Scope = scope;
        if (!grant.ResourceIndicators || services.AcceptResourceAsync == null ? resource != null : !await services.AcceptResourceAsync(client, subject.User, resource ?? subject.Resource, scope, GrantType.TokenExchange, cancellationToken).ConfigureAwait(false))
            throw new OAuth2Exception(ErrorCode.InvalidTarget, new() { Message = "invalid resource" });
        entry.Resource = resource ?? subject.Resource;
        var context = new TokenExchangeContext<TClient, TUser> { Client = client, Subject = subject, ActorToken = other, Actor = actor, Scope = scope, Resource = entry.Resource };
        CheckMayAct(services, subject, raw, actor);
        if (grant.MayActAsync != null && !await grant.MayActAsync(context, cancellationToken).ConfigureAwait(false)) throw Invalid("invalid token exchange");
        if (grant.ImpersonationAsync != null && await grant.ImpersonationAsync(context, cancellationToken).ConfigureAwait(false)) entry.Actor = subject.Actor;
        var expiry = subject.AccessTokenExpiresAt;
        if (other?.AccessTokenExpiresAt is { } limit && (expiry == null || limit < expiry)) expiry = limit;
        var issued = await GenerateUserTokenAsync(services, new(client, subject.User)
        {
            Scope = scope,
            Resource = entry.Resource,
            ExpiresAt = expiry,
            AuthenticationContext = subject.AuthenticationContext,
            Extensions = new(entry.Actor, binding)
        }, false, null, null, null, cancellationToken, entry.ExchangedFrom).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var saved = new IssuedToken<TClient, TUser>.Access(await services.Tokens.SaveAsync(issued.Token, cancellationToken).ConfigureAwait(false));
        await ClientCredentialsGrant.VerifySavedAsync(services.Tokens, issued, saved, options, cancellationToken).ConfigureAwait(false);
        return saved;
    }

    private void CheckMayAct(AuthorizationServices<TClient, TUser> services, Token<TClient, TUser> subject, string raw, ActorClaim actor)
    {
        CheckActorClaims(services, subject.Claims, actor);
        if (raw.AsSpan().Count('.') != 2) return;

        var keys = services.SigningKeys ?? throw new OAuth2Exception(ErrorCode.ServerError);
        foreach (var jwk in keys.PublicKeys)
        {
            using var key = JwsKey.ImportPublic(jwk);
            if (key.Verify(new(raw), options.Clock) is not { } payload) continue;
            // Verify has already rejected malformed and expired claims.
            var allowed = options.TokenExchange!.AllowMissingSubjectExpiryForIssuer;
            if (!payload.TryGetProperty("exp", out _) &&
                (allowed is null || allowed.All(c => c == '\ufeff' || c != '\u0085' && char.IsWhiteSpace(c)) ||
                !payload.TryGetProperty("iss", out var issuer) ||
                issuer.ValueKind != System.Text.Json.JsonValueKind.String || !issuer.ValueEquals(allowed)))
                throw Invalid("invalid token exchange");
            CheckActorClaims(services, JsonNode.Parse(payload.GetRawText())!.AsObject(), actor);
            return;
        }
        throw Invalid("invalid token exchange");
    }

    private static void CheckActorClaims(AuthorizationServices<TClient, TUser> services, JsonObject? claims, ActorClaim actor)
    {
        if (claims == null || !claims.TryGetPropertyValue("may_act", out var constraint)) return;
        if (constraint is not JsonObject required) throw Invalid("invalid token exchange");
        foreach (var pair in required)
        {
            var expected = pair.Key switch { "sub" => actor.Sub, "client_id" => actor.ClientId, "iss" => services.Issuer?.OriginalString, _ => null };
            if (expected == null || pair.Value is not JsonValue value || !value.TryGetValue<string>(out var actual) || actual != expected)
                throw Invalid("invalid token exchange");
        }
    }
}
