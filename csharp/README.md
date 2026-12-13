# Udibo.OAuth2 for .NET 10

This port is under development and has no NuGet release. Resource server,
client and authorization server support are tracked in
[#691](https://github.com/udibo/oauth2/issues/691).

The first foundation includes the immutable scope value. For example,
check the scopes of a token **after** authenticating it.

```csharp
using Udibo.OAuth2;

var granted = Scope.Parse("read write");
if (!granted.Contains(Scope.Parse("read"))) throw new UnauthorizedAccessException();
```

See the [export inventory](EXPORTS.md) and [suite inventory](VECTORS.md)
for current coverage.
