namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>An asynchronous, test-framework-independent store contract.</summary>
public sealed class ContractCase
{
    private readonly Func<CancellationToken, Task> body;
    internal ContractCase(string tag, string rule, Func<CancellationToken, Task> body)
    {
        Id = tag["[contract:".Length..^1];
        Rule = rule;
        this.body = body;
    }

    /// <summary>Stable shared contract identifier.</summary>
    public string Id { get; }
    /// <summary>The behavior this case checks.</summary>
    public string Rule { get; }

    /// <summary>Runs the case using a fresh fixture. A violation throws InvalidOperationException.</summary>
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
