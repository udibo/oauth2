using Microsoft.Extensions.Logging;

namespace Udibo.OAuth2.Identity;

#pragma warning disable CA1031 // Audit, reset and diagnostic failures cannot undo a committed operation.
internal sealed class IdentityHooks(ILogger? logger, Action<ILogger, string, Exception?> log, Func<IdentityEvent, CancellationToken, Task>? onEvent, string eventOperation, bool logOnly)
{
    internal void Report(string operation)
    {
        try { if (logger != null) log(logger, operation, null); } catch (Exception) { }
    }

    internal async Task EmitAsync(IdentityEvent notification, CancellationToken ct)
    {
        if (onEvent == null) return;
        try { await onEvent(notification, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { Report(eventOperation); }
    }

    internal async Task ThrottleAsync(IRateLimiter limiter, string key, string operation, Func<RateLimitResult, IdentityEvent> refused, CancellationToken ct)
    {
        RateLimitResult result;
        try { result = await limiter.CheckAsync(key, ct).ConfigureAwait(false) ?? throw new InvalidOperationException(); }
        catch (IdentityException) { throw; }
        catch (Exception error) when (!ct.IsCancellationRequested)
        {
            if (!logOnly) throw new IdentityException(IdentityErrorCode.RateLimited, TimeSpan.FromSeconds(1), innerException: error);
            Report(operation);
            return;
        }
        if (result.Allowed) return;
        await EmitAsync(refused(result), ct).ConfigureAwait(false);
        if (!logOnly) throw new IdentityException(IdentityErrorCode.RateLimited, result.RetryAfter);
    }

    internal async Task ResetAsync(IRateLimiter limiter, string key, CancellationToken ct)
    {
        try { await limiter.ResetAsync(key, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { Report("reset"); }
    }
}
