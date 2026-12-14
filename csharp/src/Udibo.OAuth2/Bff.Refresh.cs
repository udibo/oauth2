namespace Udibo.OAuth2;

public sealed partial class Bff
{
    private sealed record Entry(Secret Cookie, SessionData Data);
    private readonly Lock refreshGate = new();
    private readonly Dictionary<string, TaskCompletionSource<Entry?>> rotations = new(StringComparer.Ordinal);

    private readonly Dictionary<string, (Secret Next, string Digest, long Start)> successors = new(StringComparer.Ordinal);

    private void Forget(Secret cookie)
    {
        var ended = new HashSet<string>(StringComparer.Ordinal) { Hash(cookie.Expose()) };
        lock (refreshGate)
        {
            int count;
            do
            {
                count = ended.Count;
                foreach (var pair in successors)
                    if (ended.Contains(pair.Key) || ended.Contains(pair.Value.Digest))
                    {
                        ended.Add(pair.Key);
                        ended.Add(pair.Value.Digest);
                    }
            } while (ended.Count != count);
            foreach (var key in ended)
            {
                successors.Remove(key);
                if (rotations.Remove(key, out var source)) source.TrySetResult(null);
            }
        }
    }

    private async Task DestroyAsync(Secret cookie, CancellationToken ct)
    {
        Forget(cookie);
        await options.Sessions.DestroyAsync(cookie, ct).ConfigureAwait(false);
    }

    private async Task<Entry?> SuccessorAsync(Secret next, CancellationToken ct) =>
        await ReadAsync(next, ct).ConfigureAwait(false) is { } current ? new(next, current) : null;

    private Task<Entry?> RotateAsync(Entry entry, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var key = Hash(entry.Cookie.Expose());
        TaskCompletionSource<Entry?> source;
        Secret? next = null;
        lock (refreshGate)
        {
            for (int hop = 0; hop < 4 && successors.TryGetValue(key, out var link); hop++)
            {
                if (options.Clock.GetElapsedTime(link.Start) >= (options.Proxy?.RotatedCookieGrace ?? options.RotatedCookieGrace))
                {
                    successors.Remove(key);
                    break;
                }
                next = link.Next;
                key = link.Digest;
            }
            if (rotations.TryGetValue(key, out var active)) return active.Task.WaitAsync(ct);
            if (next is null)
            {
                if (rotations.Count >= 1024) throw new OAuth2Exception(ErrorCode.TemporarilyUnavailable);
                source = new(TaskCreationOptions.RunContinuationsAsynchronously);
                rotations.Add(key, source);
            }
            else source = null!;
        }
        if (next is not null) return SuccessorAsync(next, ct);
        _ = CompleteRotationAsync(key, entry, source);
        return source.Task.WaitAsync(ct);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Relay a single refresh outcome to every waiting request.")]
    private async Task CompleteRotationAsync(string key, Entry entry, TaskCompletionSource<Entry?> source)
    {
        try
        {
            var updated = options.Sessions is IRefreshLockStore locks
                ? await locks.WithRefreshLockAsync(entry.Cookie, (lease, ct) => RotateHeldAsync(entry, lease, ct), CancellationToken.None).ConfigureAwait(false)
                : await RotateHeldAsync(entry, null, CancellationToken.None).ConfigureAwait(false);
            lock (refreshGate)
            {
                if (rotations.GetValueOrDefault(key) != source) return;
                rotations.Remove(key);
                if (updated == null) Forget(entry.Cookie);
                else if (!entry.Cookie.Matches(updated.Cookie) && (options.Proxy?.RotatedCookieGrace ?? options.RotatedCookieGrace) > TimeSpan.Zero)
                {
                    if (successors.Count >= (options.Proxy?.MaxRotatedCookies ?? options.MaxRotatedCookies))
                        successors.Remove(successors.MinBy(pair => pair.Value.Start).Key);
                    successors[key] = (updated.Cookie, Hash(updated.Cookie.Expose()), options.Clock.GetTimestamp());
                }
                source.SetResult(updated);
            }
        }
        catch (Exception error)
        {
            lock (refreshGate)
            {
                if (rotations.GetValueOrDefault(key) == source) rotations.Remove(key);
                if (source.TrySetException(error)) _ = source.Task.Exception;
            }
        }
    }

    private async Task<Entry?> RotateHeldAsync(Entry entry, IRefreshLease? lease, CancellationToken ct)
    {
        var cookie = entry.Cookie;
        var data = await ReadAsync(cookie, ct).ConfigureAwait(false);
        if (data == null) return null;
        if (!data.Tokens.AccessToken.Matches(entry.Data.Tokens.AccessToken) || data.RefreshToken is not { } presented ||
            entry.Data.RefreshToken is not { } expected || !presented.Matches(expected) || data.UpdatedAt != entry.Data.UpdatedAt)
            return new(cookie, data);
        var tokens = new MemoryTokenStorage();
        var refresh = new MemoryRefreshTokenStorage();
        await tokens.SetAsync(data.Tokens, ct).ConfigureAwait(false);
        await refresh.SetAsync(presented, ct).ConfigureAwait(false);
        var client = Client(new MemoryAuthRequestStorage(options.Clock), tokens, refresh);
        TokenBundle updated;
        try { updated = await client.RefreshAsync(cancellationToken: ct).ConfigureAwait(false); }
        catch (UpstreamOAuth2Exception error) when (error.Code == ErrorCode.InvalidGrant || error.Code == ErrorCode.InvalidToken)
        {
            if (lease != null)
            {
                if (await lease.DestroyAsync(presented, ct).ConfigureAwait(false)) return null;
                var current = await ReadAsync(cookie, ct).ConfigureAwait(false);
                if (current == null) return null;
                if (current.RefreshToken is { } newer && !newer.Matches(presented)) return new(cookie, current);
                throw;
            }
            // Only an encrypted session can safely be discarded without a fenced write.
            return null;
        }
        if (updated.TokenType != TokenScheme.Bearer) throw EndpointHttp.Invalid("Unsupported session token scheme.");
        if (DirectClient.OriginalClaims(updated.IdToken) is { } claims &&
            (data.Subject != null && claims.GetProperty("sub").GetString() != data.Subject ||
             data.Issuer != null && claims.GetProperty("iss").GetString() != data.Issuer))
            throw EndpointHttp.Invalid("The session identity changed.");
        var replacement = data with
        {
            Tokens = updated,
            RefreshToken = await refresh.GetAsync(ct).ConfigureAwait(false),
            UpdatedAt = options.Clock.GetUtcNow()
        };
        var next = lease != null
            ? await lease.UpdateAsync(replacement, ct).ConfigureAwait(false)
            : await options.Sessions.UpdateAsync(cookie, replacement, ct).ConfigureAwait(false);
        var size = cookieName.Length + 1 + Uri.EscapeDataString(next.Expose()).Length;
        if (next.Expose().Length == 0 || size > 3900)
        {
            await options.Sessions.DestroyAsync(next, CancellationToken.None).ConfigureAwait(false);
            if (size > 3900) throw new SessionCookieTooLargeException(size, 3900);
            throw new InvalidOperationException("Invalid updated session cookie.");
        }
        return new(next, replacement);
    }
}
