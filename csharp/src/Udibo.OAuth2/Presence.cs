namespace Udibo.OAuth2;

/// <summary>A recorded field that distinguishes absence, explicit null and a value.</summary>
/// <typeparam name="T">The non-null field type.</typeparam>
/// <example><code>
/// static Presence&lt;string&gt; ReadName(System.Text.Json.Nodes.JsonObject json,
///     System.Text.Json.Serialization.Metadata.JsonTypeInfo&lt;string&gt; type) =&gt; PresenceJson.Read(json, "name", type);
/// </code></example>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1000", Justification = "Absent and null need an explicit field type even when there is no input value.")]
public readonly record struct Presence<T> where T : notnull
{
    private readonly T? value;
    /// <summary>Formats the state without disclosing the recorded value.</summary>
    public override string ToString() => HasValue ? "Present" : IsPresent ? "Null" : "Absent";

    private Presence(bool present, bool hasValue, T? value)
    {
        IsPresent = present;
        HasValue = hasValue;
        this.value = value;
    }

    /// <summary>Whether the member was present, including explicit null.</summary>
    public bool IsPresent { get; }
    /// <summary>Whether a non-null value was recorded.</summary>
    public bool HasValue { get; }
    /// <summary>The recorded value. Throws if the field is absent or null.</summary>
    public T Value => HasValue ? value! : throw new InvalidOperationException("The field has no value.");
    /// <summary>The default state of a missing member.</summary>
    public static Presence<T> Absent => default;
    /// <summary>A member present with JSON null.</summary>
    public static Presence<T> Null => new(true, false, default);
    /// <summary>Records an explicit non-null value.</summary>
    public static Presence<T> FromValue(T value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return new(true, true, value);
    }
}
