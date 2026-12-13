using System.Collections.Immutable;
using System.Collections.Frozen;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Udibo.OAuth2;

/// <summary>An immutable set of exact RFC 6749 scope tokens in first-seen order.</summary>
/// <example><code>
/// static bool CanRead(Scope granted) =&gt; granted.Contains(Scope.Parse("notes:read"));
/// </code></example>
[JsonConverter(typeof(ScopeConverter))]
public sealed class Scope : IEquatable<Scope>
{
    private readonly FrozenSet<string> members;

    private Scope(IEnumerable<string> values)
    {
        Tokens = values.Distinct(StringComparer.Ordinal).ToImmutableList();
        members = Tokens.ToFrozenSet(StringComparer.Ordinal);
    }

    /// <summary>Tokens in wire order, with duplicates removed.</summary>
    public IReadOnlyList<string> Tokens { get; }

    /// <summary>Reads a space-separated scope. An empty string represents the empty set.</summary>
    /// <exception cref="FormatException">A token or separator is invalid.</exception>
    public static Scope Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length == 0) return new([]);
        string[] tokens = text.Split(' ');
        foreach (var token in tokens)
        {
            if (token.Length == 0 || token.Any(c => c is < '!' or > '~' or '"' or '\\'))
                throw new FormatException("Invalid scope syntax.");
        }
        return new(tokens);
    }

    /// <summary>Checks that every required token is present.</summary>
    public bool Contains(Scope required)
    {
        ArgumentNullException.ThrowIfNull(required);
        return members.IsSupersetOf(required.members);
    }

    /// <summary>Returns the combined set, appending new tokens in their original order.</summary>
    public Scope Union(Scope other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return new(Tokens.Concat(other.Tokens));
    }

    /// <summary>Returns the tokens also present in the other scope.</summary>
    public Scope Intersect(Scope other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return new(Tokens.Where(other.members.Contains));
    }

    /// <summary>Returns the tokens absent from the other scope.</summary>
    public Scope Except(Scope other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return new(Tokens.Where(token => !other.members.Contains(token)));
    }

    /// <summary>Tests whether the sets have the same tokens.</summary>
    public static bool operator ==(Scope? left, Scope? right) => Equals(left, right);
    /// <summary>Tests whether the sets differ.</summary>
    public static bool operator !=(Scope? left, Scope? right) => !Equals(left, right);

    /// <summary>Compares sets independently of token order.</summary>
    public bool Equals(Scope? other) => other is not null && members.SetEquals(other.members);
    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as Scope);
    /// <inheritdoc/>
    public override int GetHashCode() => members.Aggregate(0, (hash, token) => hash ^ StringComparer.Ordinal.GetHashCode(token));
    /// <summary>Formats the scope for the wire.</summary>
    public override string ToString() => string.Join(' ', Tokens);
}

[System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1812", Justification = "System.Text.Json constructs this converter through JsonConverterAttribute.")]
internal sealed class ScopeConverter : JsonConverter<Scope>
{
    public override Scope Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.String) throw new JsonException();
        try { return Scope.Parse(reader.GetString()!); }
        catch (FormatException e) { throw new JsonException("Invalid scope.", e); }
    }

    public override void Write(Utf8JsonWriter writer, Scope value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value.ToString());
}
