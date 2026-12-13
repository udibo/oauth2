using System.Text.Json;

namespace Udibo.OAuth2;

public sealed partial class DirectClient
{
    private (long Version, Scope? Scope, TaskCompletionSource<TokenBundle> Source)? refreshing;

    /// <summary>Refreshes the current session, retaining an unrotated refresh token. Concurrent callers requesting the same scope
    /// share one exchange. Cancelling a wait does not cancel credential rotation.</summary>
    public Task<TokenBundle> RefreshAsync(Scope? scope = null, CancellationToken cancellationToken = default) =>
        RefreshSessionAsync(scope, null, cancellationToken);

    private Task<TokenBundle> RefreshSessionAsync(Scope? scope, long? expected, CancellationToken cancellationToken, bool quiet = false)
    {
        cancellationToken.ThrowIfCancellationRequested();
        TaskCompletionSource<TokenBundle> source;
        long current;
        lock (gate)
        {
            current = Volatile.Read(ref version);
            if (expected.HasValue && current != expected.Value) throw InvalidSession();
            if (refreshing is { } running && running.Version == current && !running.Source.Task.IsCompleted)
            {
                if (!Equals(scope, running.Scope)) throw new InvalidOperationException("A different refresh scope is already in flight.");
                return running.Source.Task.WaitAsync(cancellationToken);
            }
            source = new(TaskCreationOptions.RunContinuationsAsynchronously);
            refreshing = (current, scope, source);
        }
        _ = RotateAsync(source, current, scope, quiet);
        return source.Task.WaitAsync(cancellationToken);
    }

    private static bool SameSubject(JsonElement first, JsonElement second)
    {
        foreach (var name in new[] { "iss", "sub" })
            if (!first.TryGetProperty(name, out var a) || a.ValueKind != JsonValueKind.String ||
                !second.TryGetProperty(name, out var b) || !JsonElement.DeepEquals(a, b)) return false;
        return true;
    }

    // A previously verified credential in integrity-protected storage can have expired.
    // Only its original issuer and subject are used for continuity checks.
    internal static JsonElement? OriginalClaims(Secret? original)
    {
        if (original is null) return null;
        var parts = original.Expose().Split('.', 4);
        if (parts.Length != 3 || !CryptoProvider.TryDecode(parts[1], out var bytes)) throw InvalidSession();
        try
        {
            var claims = JsonElement.Parse(bytes, new JsonDocumentOptions { AllowDuplicateProperties = false });
            if (claims.ValueKind != JsonValueKind.Object) throw InvalidSession();
            return claims;
        }
        catch (JsonException) { throw InvalidSession(); }
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Complete all waiters with the original store or exchange error.")]
    private async Task RotateAsync(TaskCompletionSource<TokenBundle> source, long current, Scope? scope, bool quiet)
    {
        try
        {
            var snapshot = await SerializeAsync(async () =>
            {
                var token = await refresh.GetAsync(CancellationToken.None).ConfigureAwait(false);
                var bundle = await tokens.GetAsync(CancellationToken.None).ConfigureAwait(false);
                return (token, bundle);
            }, CancellationToken.None).ConfigureAwait(false);
            var presented = snapshot.token;
            if (presented is null || presented.Expose().Length == 0 || current != Volatile.Read(ref version)) throw InvalidSession();
            var original = OriginalClaims(snapshot.bundle?.IdToken);
            var (endpoints, metadata) = await ResolveAsync(CancellationToken.None).ConfigureAwait(false);
            for (int attempt = 0; ; attempt++)
            {
                if (current != Volatile.Read(ref version)) throw InvalidSession();
                var fields = new Dictionary<string, string>(StringComparer.Ordinal) { ["grant_type"] = "refresh_token", ["refresh_token"] = presented.Expose() };
                if (scope is { Tokens.Count: > 0 }) fields.Add("scope", scope.ToString());
                PendingTokens result;
                try
                {
                    result = await ExchangeAsync(fields, endpoints, metadata, default, original, CancellationToken.None).ConfigureAwait(false);
                }
                catch (UpstreamOAuth2Exception error) when (error.Code == ErrorCode.InvalidGrant)
                {
                    var replacement = await SerializeAsync(async () =>
                    {
                        if (current != Volatile.Read(ref version)) throw InvalidSession();
                        var held = await refresh.GetAsync(CancellationToken.None).ConfigureAwait(false);
                        if (held is not null && held.Expose().Length != 0 && !held.Matches(presented))
                        {
                            var latest = await tokens.GetAsync(CancellationToken.None).ConfigureAwait(false);
                            var identity = OriginalClaims(latest?.IdToken);
                            if (original.HasValue && (!identity.HasValue || !SameSubject(original.Value, identity.Value))) throw InvalidSession();
                            original = identity;
                            snapshot = (held, latest);
                            return held;
                        }
                        if (Interlocked.CompareExchange(ref version, current + 1, current) != current) throw InvalidSession();
                        try { await tokens.ClearAsync(CancellationToken.None).ConfigureAwait(false); }
                        finally
                        {
                            try { await refresh.ClearAsync(CancellationToken.None).ConfigureAwait(false); }
                            finally { await pending.ClearAsync(CancellationToken.None).ConfigureAwait(false); }
                        }
                        return null;
                    }, CancellationToken.None).ConfigureAwait(false);
                    if (replacement is null) Notify(new ClientEventArgs.LoggedOut(LogoutReason.InvalidGrant));
                    if (replacement is null || attempt != 0) throw;
                    presented = replacement;
                    continue;
                }
                result = result with { Identity = result.Identity ?? snapshot.bundle?.IdToken, Scope = result.Scope ?? scope ?? snapshot.bundle?.Scope };
                var saved = await SaveAsync(current, result, true, CancellationToken.None).ConfigureAwait(false);
                Notify(new ClientEventArgs.TokenRefreshed(saved));
                if (snapshot.bundle == null) Notify(new ClientEventArgs.Authenticated(saved));
                source.SetResult(saved);
                break;
            }
        }
        catch (Exception error)
        {
            if (!quiet && current == Volatile.Read(ref version) && (error is not UpstreamOAuth2Exception upstream || upstream.Code != ErrorCode.InvalidGrant))
                Notify(new ClientEventArgs.Failed(error));
            source.SetException(error);
            _ = source.Task.Exception;
        }
        finally { lock (gate) if (refreshing?.Source == source) refreshing = null; }
    }
}
