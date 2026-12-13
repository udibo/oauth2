using Udibo.OAuth2;
using Udibo.OAuth2.AspNetCore;
using Udibo.OAuth2.Testing;

var builder = WebApplication.CreateBuilder(args);
using var tenant = args.Contains("--smoke", StringComparer.Ordinal) ? new FakeTenant() : null;
using var testHttp = tenant?.CreateHttpClient();
var issuer = tenant?.Issuer ?? new Uri(builder.Configuration["Issuer"] ?? "https://tenant.example");
var reader = new JwksTokenReader<Client, User>(new()
{
    Issuer = issuer,
    Audience = "blog",
    Jwks = new(issuer, "/api/oauth2/jwks"),
    TrustedHttpClient = testHttp
}, new()
{
    GetClientAsync = (claims, _) => Task.FromResult<Client?>(new(claims.GetProperty("client_id").GetString()!)),
    GetUserAsync = (claims, _) => Task.FromResult<User?>(new(claims.GetProperty("sub").GetString()!))
});
builder.Services.AddAuthentication(ResourceAuthentication.Scheme)
    .AddUdiboOAuth2ResourceServer(new ResourceServer<Client, User>(reader));
builder.Services.AddAuthorizationBuilder().AddPolicy("read", p => p.RequireScope(Scope.Parse("posts:read")));
await using var app = builder.Build();
app.MapGet("/posts", () => Results.Ok("First post")).RequireAuthorization("read");
await Smoke.RunAsync(app, args, "/posts", tenant);

internal sealed record Client(string Id) : IClient;
internal sealed record User(string Id) : IUser;
