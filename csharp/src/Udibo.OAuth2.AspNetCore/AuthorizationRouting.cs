using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Udibo.OAuth2.AspNetCore;

/// <summary>Application registration for a shared, thread-safe authorization server.</summary>
/// <example><code>
/// static AuthorizationServer&lt;IClient, IUser&gt; Resolve(AuthorizationRoutingOptions&lt;IClient, IUser&gt; options) =&gt;
///     options.Server ?? throw new InvalidOperationException("Missing server.");
/// </code></example>
public sealed class AuthorizationRoutingOptions<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Prevalidated server handling the mapped endpoints.</summary>
    public AuthorizationServer<TClient, TUser>? Server { get; set; }
}

/// <summary>Register and map OAuth endpoints. Configure trusted hosts and forwarded headers before routing.</summary>
/// <example><code>
/// static void Register(IServiceCollection services, AuthorizationServer&lt;IClient, IUser&gt; instance) =&gt;
///     services.AddUdiboOAuth2AuthorizationServer(instance);
/// </code></example>
public static class AuthorizationRouting
{
    /// <summary>Registers the configured server as a singleton and validates registration on startup.</summary>
    public static IServiceCollection AddUdiboOAuth2AuthorizationServer<TClient, TUser>(this IServiceCollection services, AuthorizationServer<TClient, TUser> server)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(server);
        services.AddOptions<AuthorizationRoutingOptions<TClient, TUser>>().Configure(o => o.Server = server)
            .Validate(o => o.Server != null, "An authorization server is required.").ValidateOnStart();
        return services.AddSingleton(sp => sp.GetRequiredService<IOptions<AuthorizationRoutingOptions<TClient, TUser>>>().Value.Server!);
    }

    /// <summary>Maps the authorization server under the supplied route group. Resolve the server from the request scope.</summary>
    public static RouteGroupBuilder MapUdiboOAuth2AuthorizationServer<TClient, TUser>(this IEndpointRouteBuilder routes)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(routes);
        var group = routes.MapGroup("");
        void Bind(ServerEndpoint endpoint, Func<AuthorizationServer<TClient, TUser>, HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handle)
        {
            group.Map(endpoint.Path, (RequestDelegate)InvokeAsync);
            async Task InvokeAsync(HttpContext context)
            {
                if (await RefuseDottedHostAsync(context).ConfigureAwait(false)) return;
                var server = context.RequestServices.GetRequiredService<AuthorizationServer<TClient, TUser>>();
                Task<HttpResponseMessage> ProcessAsync(HttpRequestMessage request, CancellationToken ct) => handle(server, request, ct);
                await DispatchAsync(context, ProcessAsync).ConfigureAwait(false);
            }
        }
        Bind(ServerEndpoint.Authorization, static (s, r, ct) => s.HandleAuthorizeRequestAsync(r, ct));
        Bind(ServerEndpoint.Token, static (s, r, ct) => s.HandleTokenRequestAsync(r, ct));
        Bind(ServerEndpoint.DeviceAuthorization, static (s, r, ct) => s.HandleDeviceAuthorizationRequestAsync(r, ct));
        Bind(ServerEndpoint.Revocation, static (s, r, ct) => s.HandleRevocationRequestAsync(r, ct));
        Bind(ServerEndpoint.Introspection, static (s, r, ct) => s.HandleIntrospectionRequestAsync(r, ct));
        Bind(ServerEndpoint.Jwks, static (s, r, ct) => s.HandleJwksRequestAsync(r, ct));
        Bind(ServerEndpoint.UserInfo, static (s, r, ct) => s.HandleUserInfoRequestAsync(r, ct));
        Bind(ServerEndpoint.EndSession, static (s, r, ct) => s.HandleEndSessionRequestAsync(r, ct));
        Bind(ServerEndpoint.Metadata, static (s, r, ct) => s.HandleMetadataRequestAsync(r, ct));
        Bind(ServerEndpoint.OidcMetadata, static (s, r, ct) => s.HandleOidcMetadataRequestAsync(r, ct));
        return group;
    }

    internal static async Task DispatchAsync(HttpContext context, Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handle,
        Uri? rawAddress = null, CancellationToken cancellationToken = default)
    {
        var ct = rawAddress == null ? context.RequestAborted : cancellationToken;
        var incoming = context.Request;
        if (await RefuseDottedHostAsync(context).ConfigureAwait(false)) return;
        using var request = new HttpRequestMessage(HttpMethod.Parse(incoming.Method), rawAddress ?? new Uri(incoming.GetEncodedUrl()));
        if (rawAddress == null ? HttpMethods.IsPost(incoming.Method) :
            context.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpRequestBodyDetectionFeature>()?.CanHaveBody ??
            (incoming.ContentLength > 0 || incoming.Headers.ContainsKey("Transfer-Encoding")))
            request.Content = new BorrowedBody(incoming.Body);
        else if (rawAddress != null && (incoming.Headers.ContainsKey("Content-Type") || incoming.Headers.ContainsKey("Content-Language")))
            request.Content = new ByteArrayContent([]);
        foreach (var header in incoming.Headers)
        {
            if (!request.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray()))
                request.Content?.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray());
        }
        using var response = await handle(request, ct).ConfigureAwait(false);
        context.Response.StatusCode = (int)response.StatusCode;
        var blocked = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Connection", "Transfer-Encoding", "TE", "Keep-Alive", "Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", "Trailer", "Upgrade" };
        blocked.UnionWith(response.Headers.Connection);
        foreach (var header in response.Headers.Concat(response.Content.Headers))
        {
            if (blocked.Contains(header.Key)) continue;
            if (header.Key.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase))
                context.Response.Headers.Append(header.Key, header.Value.ToArray());
            else context.Response.Headers[header.Key] = header.Value.ToArray();
        }
        await response.Content.CopyToAsync(context.Response.Body, ct).ConfigureAwait(false);
    }

    private static async Task<bool> RefuseDottedHostAsync(HttpContext context)
    {
        if (!HostEndsInDot(context.Request)) return false;
        context.Response.StatusCode = StatusCodes.Status400BadRequest;
        context.Response.Headers.CacheControl = "no-store";
        context.Response.ContentType = "application/json";
        await context.Response.WriteAsync("{\"error\":\"invalid_request\",\"error_description\":\"request host ends in a dot\"}", context.RequestAborted).ConfigureAwait(false);
        return true;
    }

    /// <summary>One spelling of a host reaches handlers and hooks.</summary>
    internal static bool HostEndsInDot(HttpRequest request) =>
        request.Host.Host.EndsWith('.') || request.Host.Host.EndsWith("%2e", StringComparison.OrdinalIgnoreCase);

    private sealed class BorrowedBody(Stream input) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext? context) => input.CopyToAsync(stream);
        protected override Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext? context, CancellationToken cancellationToken) => input.CopyToAsync(stream, cancellationToken);
        protected override bool TryComputeLength(out long length) { length = 0; return false; }
    }
}
