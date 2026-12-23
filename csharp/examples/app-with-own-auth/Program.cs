global using Udibo.OAuth2;
global using Udibo.OAuth2.Identity;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Udibo.OAuth2.AspNetCore;
using Udibo.OAuth2.Testing;

// Development only. The issuer, password hashes and sessions live in one process.
var builder = WebApplication.CreateBuilder(args);
builder.Logging.AddFilter("Microsoft.AspNetCore.Hosting.Diagnostics", LogLevel.Warning);
var smoke = args.Contains("--smoke", StringComparer.Ordinal);
var origin = new Uri(smoke ? "https://app.example" : "https://localhost:7043");
if (!smoke) builder.WebHost.UseUrls(origin.GetLeftPart(UriPartial.Authority));
var worker = smoke ? Pkce.GenerateVerifier()
    : new Secret(builder.Configuration["WorkerSecret"] ?? throw new InvalidOperationException("Configure WorkerSecret."));
var accounts = new GuideAccounts();
var identity = new IdentityService<GuideUser>(new()
{
    Users = accounts,
    NormalizeIdentifier = Identifiers.FoldEmail,
    PasswordPolicy = new() { MinLength = 15 },
    Lockout = new DefaultAccountLockout(new MemoryLockoutStore()),
    SignInLimiter = new DefaultRateLimiter(new MemoryRateLimitStore())
});
var context = new HttpContextAccessor();
builder.Services.AddSingleton<IHttpContextAccessor>(context);
var issuer = new MemoryAuthorizationServer<Client, GuideUser>(new()
{
    Issuer = origin,
    Endpoints = new()
    {
        Authorization = new(origin, ServerEndpoint.Authorization.Path),
        Token = new(origin, ServerEndpoint.Token.Path),
        Revocation = new(origin, ServerEndpoint.Revocation.Path),
        Introspection = new(origin, ServerEndpoint.Introspection.Path),
        Jwks = new(origin, ServerEndpoint.Jwks.Path)
    },
    DeviceCode = false,
    RefreshToken = false,
    SigningKeys = new SigningKeys([SigningKey.Generate()]),
    Clients = [(new("worker", []), worker, null), (new("browser", [new Uri(origin, "/auth/callback").AbsoluteUri]), null, null)],
    AuthenticateUserAsync = async (_, request, ct) =>
    {
        // Only the application's own browser client may use this login.
        if (request.Client.Id != "browser" || context.HttpContext is not { } current) return null;
        var ticket = await current.AuthenticateAsync("local").ConfigureAwait(false);
        if (ticket.Principal?.FindFirstValue(ClaimTypes.NameIdentifier) is not { } subject ||
            ticket.Properties?.IssuedUtc is not { } issued) return null;
        var user = await accounts.FindByIdentifierAsync(ticket.Principal.Identity!.Name!, ct).ConfigureAwait(false);
        return user?.Id == subject ? new LoginResult<GuideUser>(user)
        {
            AuthenticationContext = new() { AuthTime = issued }
        } : null;
    },
    HandleConsentAsync = (request, _, scope, _) => Task.FromResult(new ConsentResult
    {
        Approved = request.Client.Id == "browser" && (scope == null || Scope.Parse("openid").Contains(scope)),
        Scope = scope
    })
});
using var transport = issuer.CreateHttpClient();
builder.Services.AddUdiboOAuth2Bff(new Bff(new()
{
    Origin = origin,
    Issuer = origin,
    TrustedHttpClient = transport,
    ClientId = "browser",
    Scope = Scope.Parse("openid"),
    Sessions = new MemorySessionStore(),
    Pending = new MemoryAuthRequestStorage(shared: true)
}));
builder.Services.AddUdiboOAuth2AuthorizationServer(issuer.Server);
builder.Services.AddAuthentication(ResourceAuthentication.Scheme)
    .AddCookie("local", options =>
    {
        options.Cookie.Name = "__Host-local";
        options.Cookie.HttpOnly = true;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Cookie.SameSite = SameSiteMode.Strict;
        options.ExpireTimeSpan = TimeSpan.FromMinutes(5);
        options.SlidingExpiration = false;
    })
    .AddUdiboOAuth2ResourceServer(new ResourceServer<Client, GuideUser>(issuer.Tokens));
builder.Services.AddAuthorization();
await using var app = builder.Build();
app.MapUdiboOAuth2AuthorizationServer<Client, GuideUser>();
app.MapUdiboOAuth2Bff();
app.MapGet("/jobs", () => Results.Ok()).RequireAuthorization(policy => policy.RequireClaim("client_id", "worker"));
app.MapGet("/", () => Results.Content("""
    <form method="post" action="/account/login"><label>Email <input name="email" type="email" required></label>
    <label>Password <input name="password" type="password" minlength="15" required></label>
    <button value="login">Sign in</button><button value="signup">Create account</button></form>
    <p role="status"></p>
    <script>
    document.querySelector("form").onsubmit = async event => {
      event.preventDefault();
      const reply = await fetch("/account/" + event.submitter.value, {
        method: "POST", headers: {"x-csrf": "1"}, body: new URLSearchParams(new FormData(event.target))
      });
      if (reply.ok) location.assign("/auth/login");
      else document.querySelector("p").textContent = "Could not sign in.";
    };
    fetch("/auth/session", {headers: {"x-csrf": "1"}}).then(r => r.json()).then(session => {
      if (session.isAuthenticated) document.querySelector("p").textContent = "Signed in";
    });
    </script>
    """, "text/html"));
app.MapPost("/account/{action}", async Task<IResult> (string action, HttpContext current, CancellationToken ct) =>
{
    current.Response.Headers.CacheControl = "no-store";
    var request = current.Request;
    if (request.Headers.Origin != origin.GetLeftPart(UriPartial.Authority) || request.Headers["x-csrf"] != "1" ||
        !request.HasFormContentType || action is not ("login" or "signup")) return Results.BadRequest();
    var form = await request.ReadFormAsync(ct).ConfigureAwait(false);
    if (form["email"] is not [{ } email] || form["password"] is not [{ } value] ||
        string.IsNullOrWhiteSpace(email) || string.IsNullOrEmpty(value) || value == Secret.Placeholder) return Results.BadRequest();
    var password = new Secret(value);
    try
    {
        var user = action == "signup"
            ? await identity.SignUpAsync(new() { ["email"] = email }, password, ct).ConfigureAwait(false)
            : await identity.SignInAsync(email, password, cancellationToken: ct).ConfigureAwait(false);
        if (user is null) return Results.Unauthorized();
        // The fixture's password grant is disabled. Never put the account password in its registry.
        issuer.Users.Register(user, user.Id, Secret.RandomToken());
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, user.Id), new Claim(ClaimTypes.Name, user.Email)], "local"));
        await current.SignInAsync("local", principal).ConfigureAwait(false);
        return Results.NoContent();
    }
    catch (IdentityException ex) when (ex.RetryAfter is { } delay)
    {
        current.Response.Headers.RetryAfter = Math.Ceiling(delay.TotalSeconds).ToString(System.Globalization.CultureInfo.InvariantCulture);
        return Results.StatusCode(StatusCodes.Status429TooManyRequests);
    }
    catch (IdentityException) { return Results.Unauthorized(); }
});
await Smoke.RunAsync(app, args, "/.well-known/oauth-authorization-server", worker: worker);

internal sealed record Client(string Id, IReadOnlyList<string> RedirectUris) : IClient
{
    public IReadOnlySet<GrantType> Grants { get; } = new HashSet<GrantType>
        { Id == "worker" ? GrantType.ClientCredentials : GrantType.AuthorizationCode };
    public AccessTokenFormat AccessTokenFormat => AccessTokenFormat.Opaque;
}
