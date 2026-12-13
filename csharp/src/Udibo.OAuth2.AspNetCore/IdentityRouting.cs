using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Udibo.OAuth2.Identity;

namespace Udibo.OAuth2.AspNetCore;

/// <summary>Application registration for shared identity handlers.</summary>
/// <example><code>
/// static IdentityRoutes&lt;IUser&gt; Resolve(IdentityRoutingOptions&lt;IUser&gt; options) =&gt;
///     options.Routes ?? throw new InvalidOperationException("Missing routes.");
/// </code></example>
public sealed class IdentityRoutingOptions<TUser> where TUser : class, IUser
{
    /// <summary>Validated routes for this user type.</summary>
    public IdentityRoutes<TUser>? Routes { get; set; }
}

/// <summary>Register the application's identity handlers and map them under a route group.</summary>
/// <example><code>
/// static void Register(IServiceCollection services, IdentityRoutes&lt;IUser&gt; instance) =&gt;
///     services.AddUdiboOAuth2Identity(instance);
/// </code></example>
public static class IdentityRouting
{
    /// <summary>Register a singleton. The service and callbacks must be safe across concurrent requests.</summary>
    public static IServiceCollection AddUdiboOAuth2Identity<TUser>(this IServiceCollection services, IdentityRoutes<TUser> routes) where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(routes);
        services.AddOptions<IdentityRoutingOptions<TUser>>().Configure(options => options.Routes = routes)
            .Validate(options => options.Routes != null, "Identity routes are required.").ValidateOnStart();
        return services.AddSingleton(sp => sp.GetRequiredService<IOptions<IdentityRoutingOptions<TUser>>>().Value.Routes!);
    }
    /// <summary>Map enabled endpoints. Configure trusted hosts and forwarded headers before routing.</summary>
    public static RouteGroupBuilder MapUdiboOAuth2Identity<TUser>(this IEndpointRouteBuilder endpoints) where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        var routes = endpoints.ServiceProvider.GetRequiredService<IdentityRoutes<TUser>>();
        var group = endpoints.MapGroup("");
        foreach (var path in routes.Paths)
        {
            Task<HttpResponseMessage> ProcessAsync(HttpRequestMessage request, CancellationToken ct) => routes.HandleAsync(path, request, ct);
            group.Map(path, (RequestDelegate)(context => AuthorizationRouting.DispatchAsync(context, ProcessAsync)));
        }
        return group;
    }
}
