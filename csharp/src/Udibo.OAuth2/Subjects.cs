using System.Collections.Frozen;
using System.Text;

namespace Udibo.OAuth2;

/// <summary>Format selected for access tokens issued to a client.</summary>
/// <example><code>
/// static bool IsOpaque(AccessTokenFormat value) =&gt; value == AccessTokenFormat.Opaque;
/// </code></example>
public enum AccessTokenFormat
{
    /// <summary>A signed RFC 9068 JWT.</summary>
    Jwt,
    /// <summary>A random reference to a stored token.</summary>
    Opaque
}

/// <summary>Approved signing algorithms for tokens issued by this server.</summary>
/// <example><code>
/// static SigningKeys ForTests() =&gt; new([SigningKey.Generate(SigningAlgorithm.ES256)]);
/// </code></example>
public enum SigningAlgorithm
{
    /// <summary>ECDSA using P-256 and SHA-256.</summary>
    ES256,
    /// <summary>RSA PKCS#1 v1.5 using SHA-256 and a modulus of at least 2048 bits.</summary>
    RS256,
    /// <summary>ML-DSA-44, when available on the host.</summary>
    MLDsa44,
    /// <summary>ML-DSA-65, when available on the host.</summary>
    MLDsa65,
    /// <summary>ML-DSA-87, when available on the host.</summary>
    MLDsa87
}

/// <summary>An application's OAuth client registration. A minimal registration permits no grants or redirects.</summary>
/// <example><code>
/// static string Subject(IClient client, IUser? user) =&gt; Subjects.Resolve(client, user);
/// </code></example>
public interface IClient
{
    /// <summary>Stable, nonempty client identifier, distinct from every user identifier.</summary>
    string Id { get; }
    /// <summary>Grants permitted for this registration.</summary>
    IReadOnlySet<GrantType> Grants => FrozenSet<GrantType>.Empty;
    /// <summary>Registered authorization callback URIs in original spelling.</summary>
    IReadOnlyList<string> RedirectUris => Array.Empty<string>();
    /// <summary>Registered return destinations after logout.</summary>
    IReadOnlyList<string> PostLogoutRedirectUris => Array.Empty<string>();
    /// <summary>Whether this registration requires DPoP-bound access tokens.</summary>
    bool DPoPBoundAccessTokens => false;
    /// <summary>Access token representation, signed JWT by default.</summary>
    AccessTokenFormat AccessTokenFormat => AccessTokenFormat.Jwt;
    /// <summary>Required access token signing algorithm, or null for the server default.</summary>
    SigningAlgorithm? AccessTokenSignedResponseAlgorithm => null;
    /// <summary>Required ID token signing algorithm, or null for the server default.</summary>
    SigningAlgorithm? IdTokenSignedResponseAlgorithm => null;
}

/// <summary>An application's resource owner.</summary>
/// <example><code>
/// static string Subject(IClient client, IUser? user) =&gt; Subjects.Resolve(client, user);
/// </code></example>
public interface IUser
{
    /// <summary>Stable, nonempty identifier used verbatim as sub. Allocate it separately from all client identifiers.</summary>
    string Id { get; }
    /// <summary>Optional username reported during introspection.</summary>
    string? Username => null;
}

/// <summary>Resolves the subject used by issued tokens.</summary>
/// <example><code>
/// static string Subject(IClient client, IUser? user) =&gt; Subjects.Resolve(client, user);
/// </code></example>
public static class Subjects
{
    private static readonly UTF8Encoding Strict = new(false, true);

    /// <summary>Returns the user's ID or the client ID when acting on its own behalf.
    /// Rejects malformed or empty IDs and a collision between the supplied IDs.
    /// The application must keep both namespaces disjoint across registrations.</summary>
    public static string Resolve(IClient client, IUser? user)
    {
        ArgumentNullException.ThrowIfNull(client);
        string clientId = client.Id;
        ArgumentException.ThrowIfNullOrEmpty(clientId, nameof(client));
        _ = Strict.GetByteCount(clientId);
        if (user == null) return clientId;
        string userId = user.Id;
        ArgumentException.ThrowIfNullOrEmpty(userId, nameof(user));
        _ = Strict.GetByteCount(userId);
        if (userId == clientId) throw new ArgumentException("User and client identifiers must be disjoint.", nameof(user));
        return userId;
    }
}
