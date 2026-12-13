using Udibo.OAuth2;
using Udibo.OAuth2.AspNetCore;
using Udibo.OAuth2.Testing;

var builder = WebApplication.CreateBuilder(args);
builder.Logging.AddFilter("Microsoft.AspNetCore.Hosting.Diagnostics", LogLevel.Warning);
var smoke = args.Contains("--smoke", StringComparer.Ordinal);
var origin = smoke ? new Uri("https://app.example") : new Uri(builder.Configuration["Origin"] ?? "https://localhost:7043");
using var tenant = smoke ? new FakeTenant() : null;
using var browser = tenant?.CreateHttpClient();
var registration = tenant?.AddClient(new Uri(origin, "/auth/callback"), confidential: false);
if (tenant != null) tenant.SignInAs(tenant.AddUser([]));
if (!smoke) builder.WebHost.UseUrls(origin.GetLeftPart(UriPartial.Authority));
var backend = new Bff(new()
{
    Origin = origin,
    TrustedHttpClient = browser,
    Issuer = tenant?.Issuer ?? new Uri(builder.Configuration["Issuer"] ?? "https://tenant.example"),
    ClientId = registration?.Id ?? builder.Configuration["ClientId"] ?? "blog",
    Scope = Scope.Parse("openid profile"),
    Sessions = new MemorySessionStore(),
    Pending = new MemoryAuthRequestStorage(shared: true)
});
builder.Services.AddUdiboOAuth2Bff(backend);
await using var app = builder.Build();
app.MapUdiboOAuth2Bff();
app.MapGet("/", () => Results.Content("<a href='/auth/login'>Sign in</a>", "text/html"));
await Smoke.RunAsync(app, args, "/", browser: browser);
