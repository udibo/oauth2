using Udibo.OAuth2;
using Udibo.OAuth2.AspNetCore;
using Udibo.OAuth2.Testing;

// Development only. The memory issuer loses registrations and grants on restart.
var builder = WebApplication.CreateBuilder(args);
builder.Logging.AddFilter("Microsoft.AspNetCore.Hosting.Diagnostics", LogLevel.Warning);
if (!args.Contains("--smoke", StringComparer.Ordinal)) builder.WebHost.UseUrls("http://localhost:5000");
var worker = args.Contains("--smoke", StringComparer.Ordinal) ? Pkce.GenerateVerifier()
    : new Secret(builder.Configuration["WorkerSecret"] ?? throw new InvalidOperationException("Configure WorkerSecret."));
var issuer = new MemoryAuthorizationServer<Client, User>(new()
{
    Issuer = new("http://localhost:5000"),
    Endpoints = new() { Token = new("http://localhost:5000/token") },
    AuthorizationCode = false,
    DeviceCode = false,
    RefreshToken = false,
    Clients = [(new("worker"), worker, null)]
});
builder.Services.AddUdiboOAuth2AuthorizationServer(issuer.Server);
builder.Services.AddAuthentication(ResourceAuthentication.Scheme)
    .AddUdiboOAuth2ResourceServer(new ResourceServer<Client, User>(issuer.Tokens));
builder.Services.AddAuthorization();
await using var app = builder.Build();
app.MapUdiboOAuth2AuthorizationServer<Client, User>();
app.MapGet("/jobs", () => Results.Ok()).RequireAuthorization();
await Smoke.RunAsync(app, args, "/.well-known/oauth-authorization-server", worker: worker);

internal sealed record Client(string Id) : IClient
{
    public IReadOnlySet<GrantType> Grants { get; } = new HashSet<GrantType> { GrantType.ClientCredentials };
    public AccessTokenFormat AccessTokenFormat => AccessTokenFormat.Opaque;
}
internal sealed record User(string Id) : IUser;
