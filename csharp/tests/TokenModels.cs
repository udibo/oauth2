using System.Text.Json.Nodes;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class TokenModels
{
    private sealed record Client(string Id) : IClient;
    private sealed record User(string Id, string Username) : IUser;

    [Fact]
    public void AccessRecordSnapshotsNestedJson()
    {
        var client = new Client("app");
        var user = new User("sub", "pat");
        var claims = new JsonObject { ["profile"] = new JsonObject { ["admin"] = false } };
        var token = new Token<Client, User>(new("credential"), client, user)
        {
            Claims = claims,
            AccessTokenExpiresAt = DateTimeOffset.UnixEpoch,
            Scope = Scope.Parse("read"),
            Resource = "https://example.org/",
            Actor = new("delegate", "app"),
            Confirmation = new("key"),
            ExchangedFrom = "parent",
            AuthenticationContext = new(),
            Nonce = "n",
            Code = new("grant"),
            CodeVerifierHash = "digest"
        };
        claims["profile"]!["admin"] = true;
        token.Claims!["profile"]!["admin"] = true;
        Assert.False(token.Claims!["profile"]!["admin"]!.GetValue<bool>());
        Assert.Same(client, token.Client);
        Assert.Same(user, token.User);
        Assert.NotNull(token.Actor);
        Assert.NotNull(token.AuthenticationContext);
        Assert.NotNull(token.AccessTokenExpiresAt);
        Assert.NotNull(token.Scope);
        Assert.NotNull(token.Resource);
        Assert.NotNull(token.Nonce);
        Assert.NotNull(token.CodeVerifierHash);
        Assert.NotNull(token.ExchangedFrom);
        Assert.NotNull(token.Confirmation);
        Assert.True(token.AccessToken.MatchesPresented("credential"));
        Assert.True(token.Code!.MatchesPresented("grant"));
    }

    [Fact]
    public void ExchangeResultsPreserveOriginalReferencesAndKeepCredentialsOutOfDiagnostics()
    {
        var token = new Token<Client, User>(new("sensitive-example"), new("web"));
        var refresh = new RefreshToken<Client, User>(token, new("sensitive-refresh"))
        {
            RefreshTokenExpiresAt = DateTimeOffset.UnixEpoch,
            FamilyId = "family",
            FamilyCreatedAt = DateTimeOffset.UnixEpoch,
            RotatedAt = null
        };
        Assert.NotNull(refresh.FamilyCreatedAt);
        Assert.NotNull(refresh.FamilyId);
        Assert.NotNull(refresh.RefreshTokenExpiresAt);
        Assert.Null(refresh.RotatedAt);
        Assert.True(refresh.Credential.MatchesPresented("sensitive-refresh"));
        var pair = new IssuedToken<Client, User>.WithRefresh(refresh);
        Assert.Same(refresh, pair.Refresh);
        Assert.Same(token, pair.Token);
        Assert.Same(token, new IssuedToken<Client, User>.Access(token).Token);
        var outcome = new CodeExchangeOutcome<Client, User>.Exchanged(pair);
        Assert.Same(pair, outcome.Token);
        Assert.Equal("WithRefresh", pair.ToString());
        Assert.Equal("Access", new IssuedToken<Client, User>.Access(token).ToString());
        Assert.Equal("Claimed", new CodeExchangeOutcome<Client, User>.Claimed().ToString());
        Assert.Equal("Accept", new ScopeDecision.Accept().ToString());
        Assert.Equal("Reject", new ScopeDecision.Reject().ToString());
        Assert.Equal("Grant", new ScopeDecision.Grant(Scope.Parse("read")).ToString());
        Assert.DoesNotContain("sensitive", outcome.ToString(), StringComparison.Ordinal);
        var error = new OAuth2Exception(ErrorCode.InvalidGrant);
        Assert.Equal("Refused", new CodeExchangeOutcome<Client, User>.Refused(error).ToString());
        Assert.Same(error, new CodeExchangeOutcome<Client, User>.Refused(error).Error);
        Assert.NotEqual<CodeExchangeOutcome<Client, User>>(outcome, new CodeExchangeOutcome<Client, User>.Claimed());
        Assert.Throws<ArgumentException>(() => new RefreshToken<Client, User>(token, new("")));
        Assert.Throws<ArgumentNullException>(() => new IssuedToken<Client, User>.WithRefresh(null!));
        Assert.Throws<ArgumentNullException>(() => new IssuedToken<Client, User>.Access(null!));
        Assert.Throws<ArgumentNullException>(() => new CodeExchangeOutcome<Client, User>.Exchanged(null!));
        Assert.Throws<ArgumentNullException>(() => new CodeExchangeOutcome<Client, User>.Refused(null!));
    }
}
