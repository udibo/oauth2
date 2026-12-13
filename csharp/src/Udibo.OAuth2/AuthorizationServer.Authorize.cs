using System.Net;
using System.Text;

namespace Udibo.OAuth2;

/// <summary>Validated authorization details available to login and consent handlers.</summary>
/// <example><code>
/// static string Application(AuthorizeAuthenticationRequest&lt;IClient&gt; request) =&gt; request.Client.Id;
/// </code></example>
public sealed class AuthorizeAuthenticationRequest<TClient> where TClient : class, IClient
{
    internal AuthorizeAuthenticationRequest(TClient client, Uri redirectUri, Scope? scope, string? resource, string[] prompt, long? maxAge, string[] acrValues)
    {
        Client = client; RedirectUri = redirectUri; RequestedScope = scope; Resource = resource; Prompt = Array.AsReadOnly(prompt); MaxAge = maxAge; AcrValues = Array.AsReadOnly(acrValues);
    }
    /// <summary>Registration whose redirect has been verified.</summary>
    public TClient Client { get; }
    /// <summary>Validated destination. Use OriginalString for precise registration spelling.</summary>
    public Uri RedirectUri { get; }
    /// <summary>Permissions requested before policy and consent.</summary>
    public Scope? RequestedScope { get; }
    /// <summary>Requested resource when enabled.</summary>
    public string? Resource { get; }
    /// <summary>Requested interaction modes.</summary>
    public IReadOnlyList<string> Prompt { get; }
    /// <summary>Maximum age of the login event in seconds. Zero requires fresh authentication.</summary>
    public long? MaxAge { get; }
    /// <summary>Preferred authentication classes.</summary>
    public IReadOnlyList<string> AcrValues { get; }
    /// <summary>Checks a session against the requested freshness and reauthentication constraints.</summary>
    public bool IsSatisfiedBy(AuthenticationContext? context, bool reauthenticated, TimeProvider clock)
        => Shortfall(context, reauthenticated, clock) == null;

    internal string? Shortfall(AuthenticationContext? context, bool reauthenticated, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clock);
        if (Prompt.Contains("login") && !reauthenticated) return "prompt=login requires the user to authenticate again";
        if (MaxAge == 0 && !reauthenticated) return "max_age=0 requires the user to authenticate again";
        if (MaxAge is not { } age) return null;
        if (context?.AuthTime is not { } at) return "max_age requires the time the user authenticated";
        var elapsed = clock.GetUtcNow().ToUnixTimeSeconds() - at.ToUnixTimeSeconds();
        if (elapsed < -60) return "the user's authentication time is in the future";
        return age > 0 && elapsed > age ? "the user's last authentication is older than max_age" : null;
    }
}

/// <summary>Result of a login hook. Supply an authenticated user or a browser response.</summary>
/// <example><code>
/// static LoginResult&lt;IUser&gt; SignedIn(IUser user) =&gt; new(user);
/// </code></example>
public sealed class LoginResult<TUser> where TUser : class, IUser
{
    /// <summary>Reports a verified user.</summary>
    public LoginResult(TUser user) => User = user ?? throw new ArgumentNullException(nameof(user));
    /// <summary>Challenges the browser interactively.</summary>
    public LoginResult(HttpResponseMessage response) => Response = response ?? throw new ArgumentNullException(nameof(response));
    /// <summary>Account signed in for this request.</summary>
    public TUser? User { get; }
    /// <summary>Interactive response. The server disposes it if interaction was forbidden.</summary>
    public HttpResponseMessage? Response { get; }
    /// <summary>Previously authorized scopes.</summary>
    public Scope? AuthorizedScope { get; init; }
    /// <summary>Whether the user reauthenticated during the request.</summary>
    public bool Reauthenticated { get; init; }
    /// <summary>Original sign-in evidence.</summary>
    public AuthenticationContext? AuthenticationContext { get; init; }
    /// <summary>Delegation chain, if an actor initiated the sign-in.</summary>
    public ActorClaim? Actor { get; init; }
}

/// <summary>Consent decision. A denied decision never issues a code.</summary>
/// <example><code>
/// static ConsentResult Decline() =&gt; new() { Approved = false };
/// </code></example>
public sealed class ConsentResult
{
    /// <summary>Whether the requested access was approved.</summary>
    public bool Approved { get; init; }
    /// <summary>Approved subset. When absent grant the policy's accepted scope.</summary>
    public Scope? Scope { get; init; }
    /// <summary>Interactive consent response returned before authorization completes.</summary>
    public HttpResponseMessage? Response { get; init; }
}

public sealed partial class AuthorizationServer<TClient, TUser>
{
    private static readonly string[] SingleAuthorizeFields = ["response_type", "client_id", "redirect_uri", "state", "scope", "code_challenge", "code_challenge_method", "nonce"];
    private static string[] Words(string? value) => (value ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries).Distinct(StringComparer.Ordinal).ToArray();

    private static HttpResponseMessage Redirect(Uri destination, Uri? issuer, string? state, Secret? code, OAuth2Exception? error)
    {
        var fields = ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(destination.Query.Split('?', 2).Last()))
            .Where(x => x.Key is not ("code" or "state" or "iss" or "error" or "error_description" or "error_uri")).ToList();
        if (!string.IsNullOrEmpty(state)) fields.Add(new("state", state));
        if (code is not null) fields.Add(new("code", code.Expose()));
        if (error != null)
        {
            fields.Add(new("error", error.Code.ToString()));
            if (error.Detail.Length != 0) fields.Add(new("error_description", error.Detail));
            if ((error.ErrorUri ?? error.Type) is { } link) fields.Add(new("error_uri", link));
        }
        if (issuer != null) fields.Add(new("iss", issuer.OriginalString));
        var query = string.Join('&', fields.Select(x => Uri.EscapeDataString(x.Key) + "=" + Uri.EscapeDataString(x.Value)));
        var response = new HttpResponseMessage(HttpStatusCode.Found);
        response.Headers.Location = new Uri(destination.OriginalString.Split('?')[0] + "?" + query);
        response.Headers.CacheControl = new() { NoStore = true };
        return response;
    }

    private Uri Destination(TClient client, string? requested)
    {
        var registered = client.RedirectUris;
        if (registered.Count == 0) throw new OAuth2Exception(ErrorCode.UnauthorizedClient, new() { Message = "no authorized redirect_uri" });
        if (string.IsNullOrEmpty(requested))
        {
            if (registered.Count != 1) throw Invalid("redirect_uri required when more than one redirect_uri is registered");
            if (RedirectUris.IsPattern(registered[0])) throw Invalid("redirect_uri required when every registered redirect_uri is a pattern");
            requested = registered[0];
        }
        if (RedirectUris.Match(registered, requested, options.IsPublicSuffix) == null ||
            requested.Any(c => char.IsControl(c) || c is '#' or '\\') || !Uri.TryCreate(requested, UriKind.Absolute, out var uri) ||
            uri.UserInfo.Length != 0 || uri.Scheme is "javascript" or "data" or "file" || uri.Scheme is "http" or "https" && uri.Host.Length == 0)
            throw new OAuth2Exception(ErrorCode.UnauthorizedClient, new() { Message = "redirect_uri not authorized" });
        return uri;
    }

    /// <summary>Handles authorization GET or form POST. Redirects only after checking the grant, client and exact registered destination.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "HTTP boundary propagates cancellation and maps other errors.")]
    public async Task<HttpResponseMessage> HandleAuthorizeRequestAsync(HttpRequestMessage request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        var endpoint = ServerEndpoint.Authorization;
        if (!endpoint.Methods.Contains(request.Method.Method)) return endpoint.Refusal();
        Uri? target = null, issuer = null;
        string? state = null;
        try
        {
            if (request.RequestUri is not { IsAbsoluteUri: true } uri) throw Invalid("absolute request URI required");
            var fields = ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(uri.Query.Split('?', 2).Last())).ToList();
            using var normalized = request.Method == HttpMethod.Post && !fields.Any(x => x.Key == "client_id") ? new HttpRequestMessage(HttpMethod.Get, uri) : null;
            if (request.Method == HttpMethod.Post && !fields.Any(x => x.Key == "client_id"))
            {
                fields.AddRange(await ReadFormAsync(request, cancellationToken).ConfigureAwait(false));
                normalized!.RequestUri = new UriBuilder(uri) { Query = string.Join('&', fields.Select(x => Uri.EscapeDataString(x.Key) + "=" + Uri.EscapeDataString(x.Value))) }.Uri;
                foreach (var header in request.Headers)
                    if (!header.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase)) normalized.Headers.TryAddWithoutValidation(header.Key, header.Value);
                foreach (var item in request.Options) normalized.Options.Set(new HttpRequestOptionsKey<object?>(item.Key), item.Value);
                request = normalized;
            }
            else if (request.Method != HttpMethod.Get && request.Method != HttpMethod.Post) throw Invalid("invalid authorization method");
            string? Get(string name) => Single(fields, name);
            foreach (var field in SingleAuthorizeFields) Get(field);
            var grant = options.AuthorizationCode ?? throw new OAuth2Exception(ErrorCode.ServerError);
            var services = await ResolveServicesAsync(request, cancellationToken).ConfigureAwait(false);
            var id = Get("client_id");
            if (string.IsNullOrEmpty(id)) throw Invalid("client_id parameter required");
            TClient? client;
            try { client = await services.Clients.GetAsync(id, cancellationToken).ConfigureAwait(false); }
            catch (OAuth2Exception e) when (e.Status < 500) { client = null; }
            catch (OAuth2Exception e) { throw new OAuth2Exception(ErrorCode.ServerError, new() { Cause = e }); }
            if (client == null || client.Id != id) throw new OAuth2Exception(ErrorCode.InvalidClient, new() { Message = "client not found" });
            if (!client.Grants.Contains(GrantType.AuthorizationCode)) throw new OAuth2Exception(ErrorCode.UnauthorizedClient, new() { Message = "client is not authorized to use the authorization_code grant type" });
            var redirect = Get("redirect_uri");
            target = Destination(client, redirect);
            state = Get("state");
            issuer = services.Issuer;
            if (fields.Any(p => p.Key == "request")) throw new OAuth2Exception(ErrorCode.RequestNotSupported, new() { Message = "request objects are not supported" });
            if (fields.Any(p => p.Key == "request_uri")) throw new OAuth2Exception(ErrorCode.RequestUriNotSupported, new() { Message = "request_uri is not supported" });
            if (string.IsNullOrEmpty(state)) throw Invalid("state required");
            if (string.IsNullOrEmpty(Get("response_type"))) throw Invalid("response_type required");
            if (Get("response_type") != "code") throw new OAuth2Exception(ErrorCode.UnsupportedResponseType, new() { Message = "response_type not supported" });
            var scope = Grants.ParseScope(Get("scope"));
            if (scope != null && (services.ScopesSupported ?? options.ScopesSupported) is { } vocabulary && !vocabulary.Contains(scope))
                throw new OAuth2Exception(ErrorCode.InvalidScope, new() { Message = "unsupported scope: " + scope.Tokens.First(t => !vocabulary.Tokens.Contains(t)) });
            var challenge = Get("code_challenge");
            var method = Get("code_challenge_method");
            if (grant.RequirePkce && string.IsNullOrEmpty(challenge)) throw Invalid("code_challenge required (PKCE is required for this grant)");
            if (method != null && string.IsNullOrEmpty(challenge)) throw Invalid("code_challenge required when code_challenge_method is set");
            if (challenge != null && !grant.ChallengeMethods.ContainsKey(method ?? "S256")) throw Invalid("unsupported code_challenge_method");
            if (challenge != null && !Pkce.IsValidChallenge(challenge, method)) throw Invalid("code_challenge must be 43-128 characters using [A-Z] / [a-z] / [0-9] / - / . / _ / ~");
            string? resource = null;
            if (services.AcceptResourceAsync != null)
            {
                var items = fields.Where(x => x.Key == "resource").ToArray();
                if (items.Length > 1) throw new OAuth2Exception(ErrorCode.InvalidTarget, new() { Message = "invalid resource" });
                if (items.Length == 1) resource = ResourceIndicator.Parse(items[0].Value);
            }
            var prompt = Words(Get("prompt"));
            bool silent = prompt.Contains("none", StringComparer.Ordinal);
            if (prompt.Any(v => !options.PromptValuesSupported.Contains(v))) throw Invalid("prompt value not supported");
            if (silent && prompt.Length > 1) throw Invalid("prompt=none cannot be combined with other prompt values");
            long? maxAge = Get("max_age") is { Length: > 0 } raw ? ProtocolText.ParseNonNegativeInteger(raw) ?? throw Invalid("max_age must be a non-negative integer") : null;
            var details = new AuthorizeAuthenticationRequest<TClient>(client, target, scope, resource, prompt, maxAge, Words(Get("acr_values")));
            var authenticate = services.AuthenticateUserAsync ?? throw new OAuth2Exception(ErrorCode.ServerError);
            var login = await authenticate(request, details, cancellationToken).ConfigureAwait(false) ?? throw new OAuth2Exception(ErrorCode.AccessDenied, new() { Message = "authentication required" });
            if (login.Response != null)
            {
                if (!silent) return login.Response;
                login.Response.Dispose();
                throw new OAuth2Exception(ErrorCode.LoginRequired);
            }
            if (details.Shortfall(login.AuthenticationContext, login.Reauthenticated, options.Clock) is { } reason) throw new OAuth2Exception(ErrorCode.LoginRequired, new() { Message = reason });
            var user = login.User!;
            _ = Subjects.Resolve(client, user);
            scope = await services.Policy.AcceptedScopeAsync(client, user, scope, cancellationToken).ConfigureAwait(false) switch
            {
                ScopeDecision.Accept => scope,
                ScopeDecision.Grant granted => granted.Scope,
                _ => throw new OAuth2Exception(ErrorCode.InvalidScope, new() { Message = scope == null ? "scope required" : "invalid scope" })
            };
            bool force = details.Prompt.Contains("consent");
            if (force && services.HandleConsentAsync == null) throw new OAuth2Exception(ErrorCode.ConsentRequired);
            if (services.HandleConsentAsync != null && (force || login.AuthorizedScope == null || scope != null && !login.AuthorizedScope.Contains(scope)))
            {
                var consent = await services.HandleConsentAsync(details, login, scope, cancellationToken).ConfigureAwait(false);
                if (consent.Response != null && (consent.Approved || consent.Scope != null) || !consent.Approved && consent.Scope != null)
                {
                    consent.Response?.Dispose();
                    throw new OAuth2Exception(ErrorCode.ServerError);
                }
                if (consent.Response != null)
                {
                    if (!silent) return consent.Response;
                    consent.Response.Dispose();
                    throw new OAuth2Exception(ErrorCode.ConsentRequired);
                }
                if (!consent.Approved) throw new OAuth2Exception(ErrorCode.AccessDenied, new() { Message = "user denied consent" });
                if (consent.Scope != null)
                {
                    if (scope == null || !scope.Contains(consent.Scope)) throw new OAuth2Exception(ErrorCode.InvalidScope);
                    scope = consent.Scope;
                }
            }
            if (services.AcceptResourceAsync != null && !await services.AcceptResourceAsync(client, user, resource, scope, GrantType.AuthorizationCode, cancellationToken).ConfigureAwait(false))
                throw new OAuth2Exception(ErrorCode.InvalidTarget, new() { Message = "invalid resource" });
            if (login.Actor != null && scope != null) scope = scope.Except(Scope.Parse("offline_access"));
            var codes = services.Codes!;
            var value = await codes.GenerateCodeAsync(client, user, scope, cancellationToken).ConfigureAwait(false);
            var expiry = await codes.ExpiresAtAsync(client, user, scope, cancellationToken).ConfigureAwait(false);
            var record = new AuthorizationCode<TClient, TUser>(value, expiry, client, user)
            {
                Scope = scope,
                RedirectUri = redirect,
                Challenge = challenge,
                ChallengeMethod = method,
                Nonce = Get("nonce"),
                Actor = login.Actor,
                AuthenticationContext = login.AuthenticationContext,
                Resource = resource
            };
            bool Matches(AuthorizationCode<TClient, TUser>? saved) => saved != null && value.Matches(saved.Code) && saved.Actor == record.Actor && saved.Resource == record.Resource &&
                saved.Challenge == challenge && saved.ChallengeMethod == method && saved.RedirectUri == redirect && saved.Nonce == record.Nonce && saved.ExpiresAt == expiry &&
                saved.Client.Id == id && saved.User.Id == user.Id && saved.Scope == scope && saved.AuthenticationContext == record.AuthenticationContext;
            cancellationToken.ThrowIfCancellationRequested();
            var persisted = await codes.SaveAsync(record, cancellationToken).ConfigureAwait(false);
            try
            {
                if (!Matches(persisted) || !Matches(await codes.GetAsync(value.Expose(), cancellationToken).ConfigureAwait(false)))
                    throw new OAuth2Exception(ErrorCode.ServerError);
            }
            catch (Exception failure)
            {
                try
                {
                    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5), options.Clock);
                    await codes.RevokeAsync(value.Expose(), timeout.Token).WaitAsync(timeout.Token).ConfigureAwait(false);
                }
                catch (Exception cleanup) { options.Report(LogFailure, cleanup); }
                cancellationToken.ThrowIfCancellationRequested();
                throw new OAuth2Exception(ErrorCode.ServerError, new() { Cause = failure });
            }
            return Redirect(target, issuer, state, value, null);
        }
        catch (Exception error)
        {
            var mapped = OAuth2Exception.FromException(error, cancellationToken);
            if (mapped.Status >= 500) options.Report(LogFailure, error);
            if (target != null && error is OAuth2Exception) return Redirect(target, issuer, state, null, mapped);
            return mapped.ToOAuth2Response();
        }
    }
}
