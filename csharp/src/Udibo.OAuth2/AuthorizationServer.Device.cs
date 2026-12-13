using System.Net;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

/// <summary>RFC 8628 device authorization and polling.</summary>
public sealed class DeviceAuthorizationGrant
{
    /// <summary>Allow a refresh credential after approval.</summary>
    public bool AllowRefreshToken { get; init; } = true;
}

public sealed partial class AuthorizationServer<TClient, TUser>
{
    /// <summary>Authenticates a device client and creates a pending authorization. The verification page approves or denies the human-entered code separately.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "The HTTP boundary maps errors and propagates request cancellation.")]
    public async Task<HttpResponseMessage> HandleDeviceAuthorizationRequestAsync(HttpRequestMessage request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        var endpoint = ServerEndpoint.DeviceAuthorization;
        if (!endpoint.Methods.Contains(request.Method.Method)) return endpoint.Refusal();
        try
        {
            var form = await ReadFormAsync(request, cancellationToken).ConfigureAwait(false);
            var text = Single(form, "scope");
            var services = await ResolveAsync(request, cancellationToken).ConfigureAwait(false);
            var caller = await ClientCredentials.Extract(request, form).AuthenticateAsync(services.Clients, false, cancellationToken).ConfigureAwait(false);
            var client = caller.Client;
            if (!client.Grants.Contains(GrantType.DeviceCode)) throw new OAuth2Exception(ErrorCode.UnauthorizedClient, new() { Message = $"client is not authorized to use the {GrantType.DeviceCode} grant type" });
            if (options.DeviceCode == null) throw new OAuth2Exception(ErrorCode.ServerError);
            Scope? scope;
            try { scope = string.IsNullOrEmpty(text) ? null : Scope.Parse(text); }
            catch (FormatException) { throw new OAuth2Exception(ErrorCode.InvalidScope, new() { Message = "invalid scope" }); }
            if (scope != null && (services.ScopesSupported ?? options.ScopesSupported) is { } supported && !supported.Contains(scope))
                throw new OAuth2Exception(ErrorCode.InvalidScope, new() { Message = "unsupported scope: " + scope.Tokens.First(x => !supported.Tokens.Contains(x)) });
            var devices = services.Devices!;
            var device = await devices.GenerateDeviceCodeAsync(client, scope, cancellationToken).ConfigureAwait(false);
            var user = await devices.GenerateUserCodeAsync(client, scope, cancellationToken).ConfigureAwait(false);
            var expiry = await devices.ExpiresAtAsync(client, scope, cancellationToken).ConfigureAwait(false);
            var interval = devices.Interval;
            if (interval.Ticks % TimeSpan.TicksPerSecond != 0 || interval.TotalSeconds is < 1 or > int.MaxValue ||
                (expiry - options.Clock.GetUtcNow()).TotalSeconds is < 1 or > int.MaxValue || device.Expose().Length == 0 || user.Expose().Length == 0)
                throw new OAuth2Exception(ErrorCode.ServerError);
            var saved = await devices.SaveAsync(new(device, user, expiry, client, interval) { Scope = scope }, cancellationToken).ConfigureAwait(false);
            var remaining = Math.Floor((expiry - options.Clock.GetUtcNow()).TotalSeconds);
            if (remaining is < 1 or > int.MaxValue || saved.Interval != interval || !device.Matches(saved.DeviceCode) || !user.Matches(saved.UserCode) || client.Id != saved.Client.Id || saved.Scope != scope || saved.Authorized || saved.Denied || saved.ExpiresAt != expiry)
                throw new OAuth2Exception(ErrorCode.ServerError);
            var fields = new JsonObject
            {
                ["device_code"] = device.Expose(),
                ["user_code"] = user.Expose(),
                ["verification_uri"] = services.VerificationUri!.OriginalString,
                ["expires_in"] = (int)remaining,
                ["interval"] = (int)interval.TotalSeconds
            };
            return NoStore(Document(fields, "no-store"));
        }
        catch (Exception error) { return AuthenticationError(request, error, cancellationToken); }
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "A failed secondary lookup cannot replace the failed poll write.")]
    private static async Task RecordPollAsync(IDeviceAuthorizationService<TClient, TUser> devices, DeviceAuthorizationKey key, TimeSpan interval, CancellationToken ct)
    {
        try { await devices.UpdateLastPolledAsync(key, interval, ct).ConfigureAwait(false); }
        catch (Exception)
        {
            ct.ThrowIfCancellationRequested();
            bool missing = false;
            try { missing = await devices.GetByDeviceCodeAsync(key.Code.Expose(), ct).ConfigureAwait(false) == null; }
            catch (Exception) { ct.ThrowIfCancellationRequested(); }
            if (missing) throw InvalidGrant("device_code already used");
            throw;
        }
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Preserve the original refusal if cleanup fails.")]
    private async Task<HttpResponseMessage> PollAsync(AuthorizationServices<TClient, TUser> services, TClient client,
        IReadOnlyList<KeyValuePair<string, string>> form, TokenConfirmation? binding, CancellationToken ct)
    {
        var value = Single(form, "device_code") ?? throw Invalid("device_code parameter required");
        if (value is "" or Secret.Placeholder) throw InvalidGrant("invalid device_code");
        var devices = services.Devices!;
        var auth = await devices.GetByDeviceCodeAsync(value, ct).ConfigureAwait(false) ?? throw InvalidGrant("invalid device_code");
        if (!auth.DeviceCode.MatchesPresented(value)) throw InvalidGrant("invalid device_code");
        if (auth.Client.Id != client.Id) throw InvalidGrant("device_code was issued to another client");
        var key = DeviceAuthorizationKey.ByDeviceCode(auth.DeviceCode);
        async Task SpendAsync() => await devices.RevokeAsync(key, ct).ConfigureAwait(false);
        async Task FailedPollAsync()
        {
            ct.ThrowIfCancellationRequested();
            try { await RecordPollAsync(devices, key, auth.Interval, ct).ConfigureAwait(false); }
            catch (Exception error) { ct.ThrowIfCancellationRequested(); options.Report(LogFailure, error); }
        }
        if (Expiry.IsExpired(options.Clock, auth.ExpiresAt))
        {
            await SpendAsync().ConfigureAwait(false);
            throw new OAuth2Exception(ErrorCode.ExpiredToken, new() { Message = "device_code has expired" });
        }
        if (auth.LastPolled is { } last && options.Clock.GetUtcNow() - last < auth.Interval)
        {
            await RecordPollAsync(devices, key, auth.Interval + TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
            throw new OAuth2Exception(ErrorCode.SlowDown, new() { Message = "polling too frequently" });
        }
        if (auth.Denied)
        {
            await SpendAsync().ConfigureAwait(false);
            throw new OAuth2Exception(ErrorCode.AccessDenied, new() { DeviceDenied = true, Message = "authorization request was denied" });
        }
        if (auth.User == null)
        {
            await RecordPollAsync(devices, key, auth.Interval, ct).ConfigureAwait(false);
            throw new OAuth2Exception(ErrorCode.AuthorizationPending, new() { Message = "authorization request is pending user approval" });
        }
        Scope? scope;
        try
        {
            scope = await services.Policy.AcceptedScopeAsync(client, auth.User, auth.Scope, ct).ConfigureAwait(false) switch
            {
                ScopeDecision.Accept => auth.Scope,
                ScopeDecision.Grant accept => accept.Scope,
                _ => throw new OAuth2Exception(ErrorCode.InvalidScope, new() { Message = auth.Scope == null ? "scope required" : "invalid scope" })
            };
            if (scope is { Tokens.Count: > 0 } && auth.Scope?.Contains(scope) != true)
                throw new OAuth2Exception(ErrorCode.InvalidScope, new() { Message = "accepted scope exceeds the approved scope" });
        }
        catch (OAuth2Exception error) when (error.Code == ErrorCode.InvalidScope) { await SpendAsync().ConfigureAwait(false); throw; }
        catch { await FailedPollAsync().ConfigureAwait(false); throw; }
        IssuedToken<TClient, TUser> issued;
        try
        {
            issued = await GenerateUserTokenAsync(services, new(client, auth.User) { Scope = scope, Extensions = new(Confirmation: binding) },
                options.DeviceCode!.AllowRefreshToken, null, null, null, ct).ConfigureAwait(false);
        }
        catch { ct.ThrowIfCancellationRequested(); await SpendAsync().ConfigureAwait(false); throw; }
        var before = Basis(issued.Token);
        var id = await PrepareAsync(services, issued.Token, null, false, ct).ConfigureAwait(false);
        if (before != Basis(issued.Token)) throw new OAuth2Exception(ErrorCode.ServerError);
        ct.ThrowIfCancellationRequested();
        if (Expiry.IsExpired(options.Clock, auth.ExpiresAt)) { await SpendAsync().ConfigureAwait(false); throw new OAuth2Exception(ErrorCode.ExpiredToken); }
        var store = (IDeviceCodeTokenStore<TClient, TUser>)services.Tokens;
        CodeExchangeOutcome<TClient, TUser> result;
        try
        {
            result = await store.ExchangeDeviceCodeAsync(value, auth, issued, ct).ConfigureAwait(false);
            if (result is CodeExchangeOutcome<TClient, TUser>.Refused { Error.Status: >= 500 } failure) throw failure.Error;
        }
        catch (OAuth2Exception e) when (e.Status < 500) { result = new CodeExchangeOutcome<TClient, TUser>.Refused(e); }
        catch { await FailedPollAsync().ConfigureAwait(false); throw; }
        if (result is CodeExchangeOutcome<TClient, TUser>.Claimed) throw InvalidGrant("device_code already used");
        if (result is CodeExchangeOutcome<TClient, TUser>.Refused refusal)
        {
            try { await SpendAsync().ConfigureAwait(false); }
            catch (Exception error) { ct.ThrowIfCancellationRequested(); options.Report(LogFailure, error); }
            throw refusal.Error;
        }
        if (result is not CodeExchangeOutcome<TClient, TUser>.Exchanged saved) throw new OAuth2Exception(ErrorCode.ServerError);
        await ClientCredentialsGrant.VerifySavedAsync(store, issued, saved.Token, options, ct).ConfigureAwait(false);
        return TokenResponse(saved.Token, id);
    }
}
