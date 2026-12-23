using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using Udibo.OAuth2.Testing;

var builder = WebApplication.CreateBuilder(args);
using var tenant = args.Contains("--smoke", StringComparer.Ordinal) ? new FakeTenant() : null;
var issuer = tenant?.Issuer ?? new Uri(builder.Configuration["Issuer"] ?? "https://tenant.example");
if (issuer.Scheme != Uri.UriSchemeHttps || issuer.UserInfo.Length != 0 || issuer.PathAndQuery != "/" || issuer.Fragment.Length != 0)
    throw new InvalidOperationException("Configure an HTTPS issuer origin.");
using var http = tenant?.CreateHttpClient() ?? new HttpClient(Udibo.OAuth2.PublicNetwork.CreateHandler());
http.MaxResponseContentBufferSize = 65536;
http.Timeout = TimeSpan.FromSeconds(10);
var jwks = await http.GetStringAsync(new Uri(issuer, "/api/oauth2/jwks"));
var keys = new JsonWebKeySet(jwks).GetSigningKeys();
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(options =>
{
    options.MapInboundClaims = false;
    options.IncludeErrorDetails = false;
    options.TokenValidationParameters = new()
    {
        ValidIssuer = issuer.OriginalString,
        ValidAudience = "blog",
        ValidTypes = ["at+jwt"],
        ValidAlgorithms = [SecurityAlgorithms.EcdsaSha256],
        IssuerSigningKeys = keys,
        ValidateIssuerSigningKey = true,
        ValidateIssuer = true,
        ValidateAudience = true,
        ValidateLifetime = true,
        ClockSkew = TimeSpan.Zero,
        IgnoreTrailingSlashWhenValidatingAudience = false
    };
    options.Events = new()
    {
        OnTokenValidated = context =>
        {
            if (context.Principal!.HasClaim(c => c.Type == "cnf")) context.Fail("A proof-bound token cannot be used as Bearer.");
            return Task.CompletedTask;
        }
    };
});
builder.Services.AddAuthorizationBuilder().AddPolicy("read", p => p.RequireAuthenticatedUser()
    .RequireAssertion(ctx => ctx.User.FindAll("scope").Any(c => c.Value.Split(' ').Contains("posts:read", StringComparer.Ordinal))));
await using var app = builder.Build();
app.MapGet("/posts", () => Results.Ok("First post")).RequireAuthorization("read");
await Smoke.RunAsync(app, args, "/posts", tenant);
