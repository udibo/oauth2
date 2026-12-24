using System.Net;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Udibo.OAuth2.AspNetCore;

/// <summary>Settings for an ASP.NET Core resource server authentication scheme.</summary>
/// <example><code>
/// static ResourceServer&lt;IClient, IUser&gt; Resolve(ResourceAuthenticationOptions&lt;IClient, IUser&gt; options) =&gt;
///     options.Server ?? throw new InvalidOperationException("Missing server.");
/// </code></example>
public sealed class ResourceAuthenticationOptions<TClient, TUser> : AuthenticationSchemeOptions where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Server used for authentication and challenges. Supply a thread-safe instance.</summary>
    public ResourceServer<TClient, TUser>? Server { get; set; }
}

/// <summary>Authentication and authorization for APIs protected by Udibo.OAuth2.</summary>
/// <example><code>
/// static void Register(IServiceCollection services, ResourceServer&lt;IClient, IUser&gt; instance) =&gt;
///     services.AddAuthentication().AddUdiboOAuth2ResourceServer(instance);
/// </code></example>
public static class ResourceAuthentication
{
    /// <summary>Default authentication scheme for resource requests.</summary>
    public const string Scheme = "Udibo.OAuth2";

    /// <summary>Register a resource server as a named authentication scheme and validate the options on startup.</summary>
    public static AuthenticationBuilder AddUdiboOAuth2ResourceServer<TClient, TUser>(this AuthenticationBuilder builder, ResourceServer<TClient, TUser> server, string scheme = Scheme) where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(server);
        ArgumentException.ThrowIfNullOrWhiteSpace(scheme);
        builder.Services.AddOptions<ResourceAuthenticationOptions<TClient, TUser>>(scheme).Validate(o => o.Server != null, "A resource server is required.").ValidateOnStart();
        return builder.AddScheme<ResourceAuthenticationOptions<TClient, TUser>, ResourceHandler<TClient, TUser>>(scheme, o => o.Server = server);
    }

    /// <summary>Require all scopes using the server's scope predicate.</summary>
    public static AuthorizationPolicyBuilder RequireScope(this AuthorizationPolicyBuilder builder, Scope scope, string scheme = Scheme)
    {
        ArgumentNullException.ThrowIfNull(scope);
        return Require(builder, scheme, id => id.Satisfies(scope), scope);
    }

    /// <summary>Require an exact, case-sensitive global role.</summary>
    public static AuthorizationPolicyBuilder RequireOAuth2Role(this AuthorizationPolicyBuilder builder, string role, string scheme = Scheme)
    {
        ArgumentException.ThrowIfNullOrEmpty(role);
        return Require(builder, scheme, id => id.Grants.HasRole(role));
    }

    /// <summary>Require an exact, case-sensitive permission.</summary>
    public static AuthorizationPolicyBuilder RequirePermission(this AuthorizationPolicyBuilder builder, string permission, string scheme = Scheme)
    {
        ArgumentException.ThrowIfNullOrEmpty(permission);
        return Require(builder, scheme, id => id.Grants.Can(permission));
    }

    private static AuthorizationPolicyBuilder Require(AuthorizationPolicyBuilder builder, string scheme, Func<ResourceIdentity, bool> condition, Scope? scope = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentException.ThrowIfNullOrWhiteSpace(scheme);
        if (!builder.AuthenticationSchemes.Contains(scheme)) builder.AddAuthenticationSchemes(scheme);
        return builder.RequireAssertion(context =>
        {
            if (context.User.Identities.OfType<ResourceIdentity>().Any(id => id.AuthenticationType == scheme && condition(id))) return true;
            if (scope != null && context.Resource is HttpContext http) http.Items.TryAdd((typeof(ResourceIdentity), scheme), scope);
            return false;
        });
    }
}

internal sealed class ResourceIdentity(string scheme, Authorization grants, Func<Scope, bool> satisfies) : ClaimsIdentity(scheme, "sub", "roles")
{
    internal Authorization Grants => grants;
    internal bool Satisfies(Scope required) => satisfies(required);
}

[System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1812", Justification = "ASP.NET Core constructs this handler through AddScheme.")]
internal sealed class ResourceHandler<TClient, TUser>(IOptionsMonitor<ResourceAuthenticationOptions<TClient, TUser>> options, ILoggerFactory logger, UrlEncoder encoder)
    : AuthenticationHandler<ResourceAuthenticationOptions<TClient, TUser>>(options, logger, encoder) where TClient : class, IClient where TUser : class, IUser
{
    private Exception? failure;

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "HTTP boundary maps errors and propagates request cancellation.")]
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var cancellation = Context.RequestAborted;
        var server = Options.Server!;
        try
        {
            if (AuthorizationRouting.HostEndsInDot(Request))
                throw new OAuth2Exception(ErrorCode.InvalidRequest, new() { Message = "request host ends in a dot" });
            using var message = new HttpRequestMessage(HttpMethod.Parse(Request.Method), Request.GetEncodedUrl());
            foreach (var header in Request.Headers)
                message.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray());
            long? start = null;
            if (!(Request.ContentLength > server.MaxTokenBodyBytes) && HttpMethods.IsPost(Request.Method) && Request.HasFormContentType && Request.ContentType!.StartsWith("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase))
            {
                Request.EnableBuffering((int)Math.Min(int.MaxValue, (long)server.MaxTokenBodyBytes + 1));
                start = Request.Body.Position;
                message.Content = new FormBody(Request.Body, server.MaxTokenBodyBytes);
                message.Content.Headers.TryAddWithoutValidation("Content-Type", Request.ContentType);
            }
            AuthenticatedContext<TClient, TUser> context;
            try { context = await server.AuthenticateAsync(message, cancellationToken: cancellation).ConfigureAwait(false); }
            finally { if (start is long offset) Request.Body.Position = offset; }

            var granted = context.Scope;
            var identity = new ResourceIdentity(Scheme.Name, context.Authorization, required => server.ScopeSatisfies(granted, required));
            identity.AddClaim(new("client_id", context.Client.Id));
            identity.AddClaim(new("sub", Subjects.Resolve(context.Client, context.User)));
            if (context.Scope != null) foreach (var scope in context.Scope.Tokens) identity.AddClaim(new("scope", scope));
            foreach (var role in context.Authorization.Roles) identity.AddClaim(new("roles", role));
            foreach (var permission in context.Authorization.Permissions) identity.AddClaim(new("permissions", permission));
            return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name));
        }
        catch (Exception error)
        {
            failure = OAuth2Exception.FromException(error, cancellation);
            return AuthenticateResult.Fail("Resource authentication failed.");
        }
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties) => WriteAsync(failure ?? new OAuth2Exception(ErrorCode.AccessDenied));

    protected override Task HandleForbiddenAsync(AuthenticationProperties properties) =>
        WriteAsync(Context.Items.TryGetValue((typeof(ResourceIdentity), Scheme.Name), out var required) && required is Scope scope ?
            new OAuth2Exception(ErrorCode.InsufficientScope, new() { Message = "insufficient scope", Extensions = new() { ["requiredScope"] = scope.ToString() } }) :
            new OAuth2Exception(ErrorCode.InsufficientPermissions));

    private async Task WriteAsync(Exception error)
    {
        var cancellation = Context.RequestAborted;
        using var message = Options.Server!.CreateErrorResponse(error, cancellation);
        Response.StatusCode = (int)message.StatusCode;
        foreach (var header in message.Headers.Concat(message.Content.Headers))
            Response.Headers[header.Key] = header.Value.ToArray();
        await message.Content.CopyToAsync(Response.Body, cancellation).ConfigureAwait(false);
    }

    private sealed class FormBody(Stream source, int limit) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => SerializeToStreamAsync(stream, context, CancellationToken.None);
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
        {
            long remaining = (long)limit + 1;
            byte[] bytes = new byte[Math.Min(8192, remaining)];
            while (remaining > 0)
            {
                var count = await source.ReadAsync(bytes.AsMemory(0, (int)Math.Min(bytes.Length, remaining)), cancellationToken).ConfigureAwait(false);
                if (count == 0) break;
                await stream.WriteAsync(bytes.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
                remaining -= count;
            }
        }
        protected override bool TryComputeLength(out long length) { length = 0; return false; }
    }
}
