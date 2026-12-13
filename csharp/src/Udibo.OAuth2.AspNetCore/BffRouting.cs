using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Udibo.OAuth2.AspNetCore;

/// <summary>Application-wide browser backend registration.</summary>
/// <example><code>
/// static Bff Resolve(BffRoutingOptions options) =&gt;
///     options.Backend ?? throw new InvalidOperationException("Missing backend.");
/// </code></example>
public sealed class BffRoutingOptions
{
    /// <summary>Validated browser backend shared across requests.</summary>
    public Bff? Backend { get; set; }
}

/// <summary>Map a browser backend on the application origin.</summary>
/// <example><code>
/// static void Register(IServiceCollection services, Bff instance) =&gt;
///     services.AddUdiboOAuth2Bff(instance);
/// </code></example>
public static class BffRouting
{
    /// <summary>Register the backend once to preserve refresh coordination and shared issuer caches.</summary>
    public static IServiceCollection AddUdiboOAuth2Bff(this IServiceCollection services, Bff backend)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(backend);
        services.AddOptions<BffRoutingOptions>().Configure(o => o.Backend = backend)
            .Validate(o => o.Backend != null, "A browser backend is required.").ValidateOnStart();
        return services.AddSingleton(sp => sp.GetRequiredService<IOptions<BffRoutingOptions>>().Value.Backend!);
    }

    /// <summary>Map configured application paths at the origin root. Include any mount prefix in BffPaths.</summary>
    public static RouteGroupBuilder MapUdiboOAuth2Bff(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        var backend = endpoints.ServiceProvider.GetRequiredService<Bff>();
        var paths = backend.Paths;
        var group = endpoints.MapGroup("");
        RequestDelegate serve = context => backend.HandleBffAsync(context, context.RequestAborted);
        group.MapGet(paths.Login, serve);
        group.MapGet(paths.Callback, serve);
        group.MapGet(paths.Session, serve);
        group.MapMethods(paths.Logout, ["GET", "POST"], serve);
        if (backend.BackchannelEnabled) group.MapPost(paths.Backchannel, serve);
        if (backend.ProxyPrefix is { } prefix) group.Map(prefix + "/{**path}", serve);
        return group;
    }

    /// <summary>Dispatch a request using its original origin-form target, without trusting the inbound Host.</summary>
    public static async Task HandleBffAsync(this Bff backend, HttpContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(backend);
        ArgumentNullException.ThrowIfNull(context);
        var raw = context.Features.Get<IHttpRequestFeature>()?.RawTarget;
        if (string.IsNullOrEmpty(raw) || !raw.StartsWith('/') || raw.Contains('#', StringComparison.Ordinal) ||
            !Uri.TryCreate("https://bff.invalid" + raw, UriKind.Absolute, out var address))
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted, cancellationToken);
        await AuthorizationRouting.DispatchAsync(context, backend.HandleAsync, address, linked.Token).ConfigureAwait(false);
    }
}
