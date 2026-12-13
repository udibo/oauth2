using System.Text.Json;

namespace Udibo.OAuth2;

/// <summary>Inclusive expiry comparisons using the caller's time source.</summary>
/// <example><code>
/// static bool Expired(TimeProvider clock, DateTimeOffset end) =&gt; Expiry.IsExpired(clock, end);
/// </code></example>
public static class Expiry
{
    /// <summary>Checks a stored instant at millisecond precision. A missing expiry never expires by time.</summary>
    public static bool IsExpired(TimeProvider clock, DateTimeOffset? expiresAt, TimeSpan skew = default)
    {
        ArgumentNullException.ThrowIfNull(clock);
        return expiresAt is { } instant && clock.GetUtcNow().ToUnixTimeMilliseconds() - instant.ToUnixTimeMilliseconds() >= skew.TotalMilliseconds;
    }

    /// <summary>Checks a JWT NumericDate against whole epoch seconds. Missing claims are expired unless explicitly optional.</summary>
    public static bool IsJwtExpired(TimeProvider clock, JsonElement exp, bool required = true, TimeSpan skew = default)
    {
        ArgumentNullException.ThrowIfNull(clock);
        return IsJwtExpired(clock.GetUtcNow().ToUnixTimeSeconds(), exp, required, skew);
    }

    internal static bool IsJwtExpired(long now, JsonElement exp, bool required, TimeSpan skew)
    {
        if (exp.ValueKind == JsonValueKind.Undefined) return required;
        if (exp.ValueKind != JsonValueKind.Number || !exp.TryGetDouble(out double seconds)) return true;
        double deadline = seconds + skew.TotalSeconds;
        return !double.IsFinite(deadline) || now >= deadline;
    }
}
