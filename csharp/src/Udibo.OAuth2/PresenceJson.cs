using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;

namespace Udibo.OAuth2;

/// <summary>Reads and writes a three-state member using explicit serializer metadata.</summary>
/// <example><code>
/// static Presence&lt;string&gt; ReadName(System.Text.Json.Nodes.JsonObject json,
///     System.Text.Json.Serialization.Metadata.JsonTypeInfo&lt;string&gt; type) =&gt; PresenceJson.Read(json, "name", type);
/// </code></example>
public static class PresenceJson
{
    private static void Validate(JsonObject parent)
    {
        ArgumentNullException.ThrowIfNull(parent);
        if (parent.Options?.PropertyNameCaseInsensitive == true)
            throw new ArgumentException("JSON member names must be case-sensitive.", nameof(parent));
    }

    /// <summary>Reads a named field without conflating JSON null and absence.</summary>
    public static Presence<T> Read<T>(JsonObject parent, string name, JsonTypeInfo<T> typeInfo) where T : notnull
    {
        Validate(parent);
        ArgumentNullException.ThrowIfNull(typeInfo);
        if (!parent.TryGetPropertyValue(name, out var node)) return Presence<T>.Absent;
        return node is null ? Presence<T>.Null : Presence<T>.FromValue(node.Deserialize(typeInfo) ?? throw new JsonException());
    }

    /// <summary>Replaces the named field, removing it only for the absent state.</summary>
    public static void Write<T>(JsonObject parent, string name, Presence<T> field, JsonTypeInfo<T> typeInfo) where T : notnull
    {
        Validate(parent);
        ArgumentNullException.ThrowIfNull(typeInfo);
        if (!field.IsPresent) parent.Remove(name);
        else parent[name] = field.HasValue ? JsonSerializer.SerializeToNode(field.Value, typeInfo) ?? throw new JsonException() : null;
    }
}
