using Microsoft.Extensions.Logging;

/// <summary>Writes every library log entry to standard error, where the runner reads the harness's log.</summary>
internal sealed class StderrLogger : ILogger
{
    internal static readonly StderrLogger Instance = new();
    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
    public bool IsEnabled(LogLevel logLevel) => true;
    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
        Console.Error.WriteLine($"{logLevel}: {formatter(state, exception)} {exception}");
}
