namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>An asynchronous, test-framework-independent store contract.</summary>
/// <example><code>
/// static async Task RunRowAsync(ContractCase test, Action&lt;string, string&gt; skip, CancellationToken ct)
/// {
///     if (test.SkipReason is string reason)
///     {
///         skip(test.Id, reason);
///         return;
///     }
///     await test.RunAsync(ct);
/// }
/// </code></example>
public sealed class ContractCase
{
    private readonly Func<CancellationToken, Task> body;
    internal ContractCase(string tag, string rule, Func<CancellationToken, Task> body)
    {
        Id = tag["[contract:".Length..^1];
        Rule = rule;
        this.body = body;
    }

    internal ContractCase(string tag, string rule, string reason)
        : this(tag, rule, _ => throw new InvalidOperationException(reason)) => SkipReason = reason;

    internal static ContractCase For<TFixture>(string tag, string rule, Func<CancellationToken, Task<TFixture>> create,
        Func<TFixture, Func<Task>?> cleanup, Func<TFixture, CancellationToken, Task<bool>> check) => new(tag, rule, async ct =>
    {
        var fixture = await create(ct).ConfigureAwait(false);
        try { if (!await check(fixture, ct).ConfigureAwait(false)) throw new InvalidOperationException(rule); }
        finally { if (cleanup(fixture) is { } dispose) await dispose().ConfigureAwait(false); }
    });

    internal static async Task<T[]> RaceAsync<T>(int count, Func<int, Task<T>> action, CancellationToken ct)
    {
        var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var tasks = Enumerable.Range(0, count).Select(async i =>
        {
            await start.Task.WaitAsync(ct).ConfigureAwait(false);
            return await action(i).ConfigureAwait(false);
        }).ToArray();
        start.SetResult();
        return await Task.WhenAll(tasks).ConfigureAwait(false);
    }

    /// <summary>Reason the selected profile excludes this case. Test adapters must report this as a named skip.</summary>
    public string? SkipReason { get; }

    /// <summary>Stable shared contract identifier.</summary>
    public string Id { get; }
    /// <summary>The behavior this case checks.</summary>
    public string Rule { get; }

    /// <summary>Runs the case using a fresh fixture. A violation or a call on an inapplicable case throws InvalidOperationException. Check SkipReason first.</summary>
    public async Task RunAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        await body(timeout.Token).WaitAsync(timeout.Token).ConfigureAwait(false);
    }

    /// <summary>Returns the stable identifier for test discovery.</summary>
    public override string ToString() => Id;
}
