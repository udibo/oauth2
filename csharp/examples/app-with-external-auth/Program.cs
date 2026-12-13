using Udibo.OAuth2;
using Udibo.OAuth2.AspNetCore;

var builder = WebApplication.CreateBuilder(args);
builder.Logging.AddFilter("Microsoft.AspNetCore.Hosting.Diagnostics", LogLevel.Warning);
var origin = new Uri(builder.Configuration["Origin"] ?? "https://localhost:7043");
if (!args.Contains("--smoke", StringComparer.Ordinal)) builder.WebHost.UseUrls(origin.GetLeftPart(UriPartial.Authority));
var backend = new Bff(new()
{
    Origin = origin,
    Issuer = new(builder.Configuration["Issuer"] ?? "https://tenant.example"),
    ClientId = builder.Configuration["ClientId"] ?? "blog",
    Scope = Scope.Parse("openid profile"),
    Sessions = new MemorySessionStore(),
    Pending = new MemoryAuthRequestStorage(shared: true)
});
builder.Services.AddUdiboOAuth2Bff(backend);
await using var app = builder.Build();
app.MapUdiboOAuth2Bff();
app.MapGet("/", () => Results.Content("<a href='/auth/login'>Sign in</a>", "text/html"));
await Smoke.RunAsync(app, args, "/");
