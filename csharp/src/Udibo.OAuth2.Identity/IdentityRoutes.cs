using System.Collections.Immutable;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Identity;

/// <summary>The successful password operation that precedes an application session decision.</summary>
/// <example><code>
/// static bool IsRegistration(AuthenticatedAction value) =&gt; value == AuthenticatedAction.SignUp;
/// </code></example>
public enum AuthenticatedAction
{
    /// <summary>Created a local account.</summary>
    SignUp,
    /// <summary>Verified an existing account.</summary>
    SignIn
}

/// <summary>Application callbacks and limits for identity HTTP endpoints.</summary>
/// <example><code>
/// static IdentityRoutes&lt;IUser&gt; Routes(IdentityService&lt;IUser&gt; service) =&gt;
///     new(service, new IdentityRouteOptions&lt;IUser&gt; { AllowedOrigins = ["https://app.example"] });
/// </code></example>
public sealed record IdentityRouteOptions<TUser> where TUser : class, IUser
{
    /// <summary>Create the application session or begin a second-factor challenge after registration or password sign-in. Omit to disable both endpoints.</summary>
    public Func<HttpRequestMessage, TUser, AuthenticatedAction, CancellationToken, Task<HttpResponseMessage>>? OnAuthenticatedAsync { get; init; }
    /// <summary>Read the signed-in subject from the application session. Omit to disable the verification endpoint.</summary>
    public Func<HttpRequestMessage, CancellationToken, Task<string?>>? SessionUserIdAsync { get; init; }
    /// <summary>Additional trusted browser origins, including scheme and any non-default port.</summary>
    public ImmutableArray<string> AllowedOrigins { get; init; } = [];
    /// <summary>Maximum size of a form or JSON document in bytes.</summary>
    public int MaxBodyBytes { get; init; } = 65536;
}

/// <summary>HTTP password and verification handlers. Mount under a path prefix in the adapter. The application owns sessions.</summary>
/// <example><code>
/// static IdentityRoutes&lt;IUser&gt; Routes(IdentityService&lt;IUser&gt; service) =&gt;
///     new(service, new IdentityRouteOptions&lt;IUser&gt; { AllowedOrigins = ["https://app.example"] });
/// </code></example>
public sealed class IdentityRoutes<TUser> where TUser : class, IUser
{
    private readonly IdentityService<TUser> service;
    private readonly IdentityRouteOptions<TUser> options;
    /// <summary>Validate the trusted origins and register only the endpoints with required callbacks.</summary>
    public IdentityRoutes(IdentityService<TUser> service, IdentityRouteOptions<TUser> options)
    {
        ArgumentNullException.ThrowIfNull(service);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.MaxBodyBytes);
        if (options.AllowedOrigins.IsDefault || options.AllowedOrigins.Any(origin => !ValidOrigin(origin, out _))) throw new ArgumentException("Expected a list of exact HTTP origins.", nameof(options));
        this.service = service;
        this.options = options;
        var paths = ImmutableArray.CreateBuilder<string>();
        if (options.OnAuthenticatedAsync != null) paths.AddRange("/signup", "/signin");
        if (service.HasMail) paths.AddRange("/password/reset-request", "/password/reset");
        if (service.HasMail && options.SessionUserIdAsync != null) paths.Add("/email/verify");
        Paths = paths.ToImmutable();
    }
    /// <summary>Relative paths enabled by the application.</summary>
    public ImmutableArray<string> Paths { get; }
    private static bool ValidOrigin(string origin, out Uri? uri) => Uri.TryCreate(origin, UriKind.Absolute, out uri) && uri.Scheme is "https" or "http" && uri.UserInfo.Length == 0 && (uri.GetLeftPart(UriPartial.Authority).Equals(origin, StringComparison.OrdinalIgnoreCase) || uri.IsDefaultPort && FormattableString.Invariant($"{uri.GetLeftPart(UriPartial.Authority)}:{uri.Port}").Equals(origin, StringComparison.OrdinalIgnoreCase));
    private bool Trusted(HttpRequestMessage request)
    {
        static string? One(HttpRequestMessage request, string name) => request.Headers.TryGetValues(name, out var values) ? string.Join(',', values) : null;
        var site = One(request, "Sec-Fetch-Site");
        var origin = One(request, "Origin");
        if (origin is null) return site is null or "same-origin" or "none";
        if (!ValidOrigin(origin, out var page)) return false;
        if (options.AllowedOrigins.Contains(origin, StringComparer.OrdinalIgnoreCase)) return true;
        if (site is not (null or "same-origin" or "none")) return false;
        return request.RequestUri is { IsAbsoluteUri: true } target && page!.Authority.Equals(target.Authority, StringComparison.OrdinalIgnoreCase) && (page.Scheme == target.Scheme || page.Scheme == "https" && target.Scheme == "http");
    }
    private static HttpResponseMessage Json(HttpStatusCode status, JsonObject body) => new(status) { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json"), Headers = { CacheControl = new CacheControlHeaderValue { NoStore = true } } };
    private static HttpResponseMessage Error(HttpStatusCode status, string error) => Json(status, new() { ["error"] = error });
    private static HttpResponseMessage Ok() => Json(HttpStatusCode.OK, new() { ["ok"] = true });
    private static JsonObject Decode(byte[] bytes, string? media)
    {
        if (media?.Equals("application/json", StringComparison.OrdinalIgnoreCase) == true)
        {
            JwsKey.ValidateJson(bytes);
            return JsonNode.Parse(bytes, documentOptions: new() { AllowDuplicateProperties = false }) as JsonObject ?? throw new FormatException();
        }
        if (media != null && !media.Equals("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase)) throw new FormatException();
        var body = new JsonObject();
        foreach (var (key, value) in ProtocolText.DecodeForm(bytes)) if (!body.TryAdd(key, value)) throw new FormatException();
        return body;
    }
    /// <summary>Handle a request at its relative path. Enforce the origin policy before reading credentials.</summary>
    public async Task<HttpResponseMessage> HandleAsync(string path, HttpRequestMessage request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        if (!Paths.Contains(path, StringComparer.Ordinal)) return new(HttpStatusCode.NotFound);
        if (request.Method != HttpMethod.Post)
        {
            var refusal = new HttpResponseMessage(HttpStatusCode.MethodNotAllowed);
            refusal.Content.Headers.Allow.Add("POST");
            return refusal;
        }
        if (!Trusted(request)) return Error(HttpStatusCode.Forbidden, "forbidden_origin");
        JsonObject body;
        try
        {
            var content = request.Content ?? throw new FormatException();
            if (content.Headers.ContentLength > options.MaxBodyBytes) return Error(HttpStatusCode.RequestEntityTooLarge, "invalid_request");
            await content.LoadIntoBufferAsync(options.MaxBodyBytes, cancellationToken).ConfigureAwait(false);
            var bytes = await content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
            if (bytes.Length > options.MaxBodyBytes) return Error(HttpStatusCode.RequestEntityTooLarge, "invalid_request");
            body = Decode(bytes, content.Headers.ContentType?.MediaType);
        }
        catch (HttpRequestException ex) when (ex.HttpRequestError == HttpRequestError.ConfigurationLimitExceeded) { return Error(HttpStatusCode.RequestEntityTooLarge, "invalid_request"); }
        catch (Exception e) when (e is FormatException or JsonException or InvalidOperationException or HttpRequestException or IOException) { cancellationToken.ThrowIfCancellationRequested(); return Error(HttpStatusCode.BadRequest, "invalid_request"); }
        string Field(string name) => ProviderHttp.Text(body[name]) ?? "";
        if (Field("password") == Secret.Placeholder || Field("token") == Secret.Placeholder) return Error(HttpStatusCode.BadRequest, "invalid_request");
        var ct = cancellationToken;
        try
        {
            switch (path)
            {
                case "/signup":
                    var password = Field("password");
                    if (password.Length == 0) return Error(HttpStatusCode.BadRequest, "invalid_request");
                    body.Remove("password");
                    var created = await service.SignUpAsync(body, new(password), ct).ConfigureAwait(false);
                    return await options.OnAuthenticatedAsync!(request, created, AuthenticatedAction.SignUp, ct).ConfigureAwait(false);
                case "/signin":
                    var user = await service.SignInAsync(Field("identifier"), new(Field("password")), ct).ConfigureAwait(false);
                    if (user is null) return Error(HttpStatusCode.Unauthorized, "invalid_credentials");
                    return await options.OnAuthenticatedAsync!(request, user, AuthenticatedAction.SignIn, ct).ConfigureAwait(false);
                case "/password/reset-request":
                    await service.RequestPasswordResetAsync(Field("email"), ct).ConfigureAwait(false);
                    return Ok();
                case "/password/reset":
                    return await service.ResetPasswordAsync(new(Field("token")), new(Field("password")), ct).ConfigureAwait(false) is null ? Error(HttpStatusCode.BadRequest, "invalid_token") : Ok();
                default:
                    var session = await options.SessionUserIdAsync!(request, ct).ConfigureAwait(false);
                    var result = await service.VerifyEmailAsync(new(Field("token")), session, ct).ConfigureAwait(false);
                    return result.Status switch
                    {
                        LinkStatus.Success => Json(HttpStatusCode.OK, new() { ["ok"] = true, ["userId"] = result.UserId }),
                        LinkStatus.SignInRequired => Error(HttpStatusCode.Unauthorized, "sign_in_required"),
                        LinkStatus.WrongAccount => Error(HttpStatusCode.Forbidden, "wrong_account"),
                        LinkStatus.Expired => Error(HttpStatusCode.BadRequest, "token_expired"),
                        _ => Error(HttpStatusCode.BadRequest, "token_invalid")
                    };
            }
        }
        catch (IdentityException error)
        {
            var response = Error((HttpStatusCode)error.Status, error.WireCode);
            if (error.RetryAfter is { } delay) response.Headers.TryAddWithoutValidation("Retry-After", Math.Ceiling(delay.TotalSeconds).ToString(System.Globalization.CultureInfo.InvariantCulture));
            return response;
        }
#pragma warning disable CA1031 // Application callbacks and stores must not disclose their exceptions on the wire.
        catch (Exception) when (!ct.IsCancellationRequested) { return Error(HttpStatusCode.InternalServerError, "server_error"); }
#pragma warning restore CA1031
    }
}
