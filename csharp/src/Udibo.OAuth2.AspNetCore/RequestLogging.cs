using System.Net;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Udibo.OAuth2.AspNetCore;

/// <summary>Request summaries that omit the origin, query values, headers and body.
/// Keep secrets out of paths and parameter names. Configure other logging providers independently.</summary>
/// <example><code>
/// static string ForLog(Uri target) =&gt; RequestLogging.RedactedRequestTarget(target);
/// </code></example>
public static class RequestLogging
{
    private static readonly Action<ILogger, string, string, int, long, string, Exception?> Completed =
        LoggerMessage.Define<string, string, int, long, string>(LogLevel.Information, new EventId(1, "RequestCompleted"),
            "{Method} {Target} {StatusCode} {ElapsedMilliseconds}ms{Nested}");

    private sealed class Group
    {
        internal readonly List<string> Calls = [];
        internal bool Completed;
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Logging must preserve handler results, exceptions and cancellation.")]
    private static void Write(ILogger logger, string method, string target, int status, long duration, string nested)
    {
        try { Completed(logger, method, target, status, duration, nested, null); }
        catch (Exception) { }
    }

    /// <summary>Return an absolute HTTP URL's path and encoded query names in request order.
    /// Repeated names are retained and every value is replaced with [redacted].</summary>
    public static string RedactedRequestTarget(Uri url)
    {
        ArgumentNullException.ThrowIfNull(url);
        if (!url.IsAbsoluteUri || url.Scheme is not ("https" or "http")) throw new ArgumentException("Expected an absolute HTTP URL.", nameof(url));
        return Redact(url.AbsolutePath, url.Query);
    }

    private static string Redact(string path, string? query)
    {
        if (string.IsNullOrEmpty(query)) return path;
        var result = new StringBuilder(path);
        char separator = '?';
        foreach (var entry in query.AsSpan(1).Split('&'))
        {
            var field = query.AsSpan(1)[entry];
            if (field.IsEmpty) continue;
            int equals = field.IndexOf('=');
            string name = WebUtility.UrlDecode((equals < 0 ? field : field[..equals]).ToString());
            result.Append(separator).Append(RedirectUris.EncodeComponent(name)).Append("=[redacted]");
            separator = '&';
        }
        return result.ToString();
    }

    /// <summary>Log a summary after downstream processing. Nested calls through the same middleware appear in completion order. Calls that finish later are logged separately.
    /// This middleware does not change the framework's hosting diagnostics or reverse proxy logs.</summary>
    public static IApplicationBuilder UseUdiboOAuth2RequestLogging(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        var logger = app.ApplicationServices.GetRequiredService<ILoggerFactory>().CreateLogger("Udibo.OAuth2.AspNetCore.RequestLogging");
        var clock = app.ApplicationServices.GetService<TimeProvider>() ?? TimeProvider.System;
        var current = new AsyncLocal<Group?>();
        return app.Use(next => async context =>
        {
            if (!logger.IsEnabled(LogLevel.Information))
            {
                await next(context).ConfigureAwait(false);
                return;
            }
            var request = context.Request;
            string method = Uri.EscapeDataString(request.Method);
            string path = request.PathBase.Add(request.Path).ToUriComponent();
            string target = Redact(path.Length == 0 ? "/" : path, request.QueryString.Value);
            long started = clock.GetTimestamp();
            var outer = current.Value;
            var group = outer ?? new Group();
            current.Value = group;
            int status = 500;
            try
            {
                await next(context).ConfigureAwait(false);
                status = context.Response.StatusCode;
            }
            finally
            {
                current.Value = outer;
                long duration = (long)Math.Round(clock.GetElapsedTime(started).TotalMilliseconds, MidpointRounding.AwayFromZero);
                string? nested = null;
                lock (group)
                {
                    if (outer == null)
                    {
                        group.Completed = true;
                        nested = group.Calls.Count == 0 ? "" : " [" + string.Join(", ", group.Calls) + "]";
                        group.Calls.Clear();
                    }
                    else if (group.Completed)
                    {
                        method = "(in-process) " + method;
                        nested = "";
                    }
                    else group.Calls.Add(FormattableString.Invariant($"{method} {target} {status} {duration}ms"));
                }
                if (nested != null) Write(logger, method, target, status, duration, nested);
            }
        });
    }
}
