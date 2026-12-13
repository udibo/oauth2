namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>Test hook for stores with an asynchronous gap after acquiring the exclusive claim.
/// Pass the supplied barrier to each worker in an isolated contract fixture.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;ClaimBarrier, CancellationToken, Task&lt;ExchangeFixture&lt;IClient, IUser, IAuthorizationCodeService&lt;IClient, IUser&gt;, IAuthorizationCodeTokenStore&lt;IClient, IUser&gt;&gt;&gt;&gt; create) =&gt;
///     GrantContracts.Codes(create);
/// </code></example>
public sealed class ClaimBarrier
{
    private readonly TaskCompletionSource reached = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource resume = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int armed;
    private bool fail;
    internal ClaimBarrier() { }
    internal bool BeforeRotation { get; set; }

    /// <summary>Await at entry to RotateAsync before acquiring the claim. This makes a caller that already read the parent lose to a concurrent rotation.</summary>
    public Task BeforeRotationAsync(CancellationToken cancellationToken = default) =>
        BeforeRotation ? PauseAsync(cancellationToken) : Task.CompletedTask;

    /// <summary>Await immediately after the claim and before the insert, inside the transaction.
    /// On an injected exception, roll back as on an insert failure and propagate the error.</summary>
    public Task AfterClaimAsync(CancellationToken cancellationToken = default) =>
        BeforeRotation ? Task.CompletedTask : PauseAsync(cancellationToken);

    private async Task PauseAsync(CancellationToken cancellationToken)
    {
        if (Interlocked.Exchange(ref armed, 0) == 0) return;
        reached.SetResult();
        await resume.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        if (fail) throw new IOException("Injected insert failure.");
    }

    internal void Arm(bool failure = false)
    {
        fail = failure;
        Volatile.Write(ref armed, 1);
    }

    internal async Task WaitAsync(Task operation, CancellationToken ct)
    {
        await Task.WhenAny(operation, reached.Task).WaitAsync(TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);
        if (!reached.Task.IsCompleted) throw new InvalidOperationException(BeforeRotation ? "Store did not await BeforeRotationAsync." : "Store did not await AfterClaimAsync.");
    }

    internal void Release() => resume.TrySetResult();

    internal async Task<T[]> RaceAsync<T>(Func<Task<T>> first, Func<Task<T>> second, bool unrelated, CancellationToken ct)
    {
        Arm();
        var held = first();
        Task<T>? contender = null;
        try
        {
            await WaitAsync(held, ct).ConfigureAwait(false);
            contender = second();
            if (unrelated) await contender.WaitAsync(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
            else await Task.WhenAny(contender, Task.Delay(TimeSpan.FromMilliseconds(100), ct)).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            if (held.IsCompleted) throw new InvalidOperationException("The transaction did not remain suspended.");
        }
        finally
        {
            Release();
            await Task.WhenAll(held, (Task?)contender ?? Task.CompletedTask).WaitAsync(TimeSpan.FromSeconds(10), CancellationToken.None).ConfigureAwait(false);
        }
        return [await held.ConfigureAwait(false), await contender.ConfigureAwait(false)];
    }

    internal async Task RollbackAsync(Func<Task> start, CancellationToken ct)
    {
        Arm(true);
        var attempt = start();
        try { await WaitAsync(attempt, ct).ConfigureAwait(false); }
        catch
        {
            Release();
            await attempt.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken.None).ConfigureAwait(false);
            throw;
        }
        Release();
        try { await attempt.WaitAsync(TimeSpan.FromSeconds(10), ct).ConfigureAwait(false); }
        catch (Exception e) when (e is not (OperationCanceledException or TimeoutException)) { return; }
        throw new InvalidOperationException("The store swallowed the insert failure.");
    }
}
