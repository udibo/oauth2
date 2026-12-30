using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Udibo.OAuth2.Identity;

namespace Udibo.OAuth2.AspNetCore;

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
        return services.AddSingleton(routes);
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
