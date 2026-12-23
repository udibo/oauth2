namespace Udibo.OAuth2.Testing;

/// <summary>A thread-safe UTC clock for testing wall time and elapsed intervals. System timers remain real.</summary>
/// <param name="start">Initial instant.</param>
/// <example><code>
/// static void Expire(ManualClock clock) =&gt; clock.Advance(TimeSpan.FromHours(1));
/// </code></example>
public sealed class ManualClock(DateTimeOffset start) : TimeProvider
{
    /// <summary>Starts at the current UTC time.</summary>
    public ManualClock() : this(DateTimeOffset.UtcNow) { }

    private long timestamp;
    private readonly Lock gate = new();
    private DateTimeOffset now = start.ToUniversalTime();

    /// <inheritdoc/>
    public override TimeZoneInfo LocalTimeZone => TimeZoneInfo.Utc;
    /// <inheritdoc/>
    public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    /// <inheritdoc/>
    public override DateTimeOffset GetUtcNow()
    {
        lock (gate) return now;
    }
    /// <inheritdoc/>
    public override long GetTimestamp()
    {
        lock (gate) return timestamp;
    }

    /// <summary>Sets wall time in either direction without changing elapsed time.</summary>
    public void Set(DateTimeOffset instant)
    {
        lock (gate) now = instant.ToUniversalTime();
    }

    /// <summary>Moves both wall time and monotonic time forward atomically.</summary>
    public void Advance(TimeSpan amount)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(amount, TimeSpan.Zero);
        lock (gate)
        {
            var next = checked(timestamp + amount.Ticks);
            now = now.Add(amount);
            timestamp = next;
        }
    }
}
