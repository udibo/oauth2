# Udibo.OAuth2.Identity

Add account sign-in, password recovery, MFA and passkeys to an application. Configure one long-lived IdentityService with a transactional user store. Share throttling and lockout state across application instances.

Targets .NET 10. Use matching Udibo.OAuth2 package versions.

[Add sign-in](https://www.udibo.com/docs/oauth2/csharp/guides/add-login) | [Examples](https://github.com/udibo/oauth2/tree/main/csharp/examples)

## Check two password rules together

A registration form can show all the issues returned by
`PasswordPolicy.CheckAsync` in one pass. This example uses generated
test input and adds a validator that rejects a specific test value.

With the .NET 10 SDK, run these commands in an empty directory.

```sh
dotnet new console --framework net10.0
dotnet add package Udibo.OAuth2.Identity --version 0.1.0
```

Replace `Program.cs` and run `dotnet run`.

```csharp
var policy = new Udibo.OAuth2.Identity.PasswordPolicy
{
    MinLength = 15,
    Validators = [
        (value, _) => Task.FromResult<string?>(
            value.MatchesPresented(new string('a', 12))
                ? "Choose a different value." : null)
    ]
};
var input = new Udibo.OAuth2.Secret(new string('a', 12));
var result = await policy.CheckAsync(input);
if (result.Ok || result.Issues.Length != 2)
    throw new InvalidOperationException("Expected both rules to report an issue.");
Console.WriteLine(result.Issues.Length);
```

Expect `2`. The input is too short and matches the blocked
value. The callback runs even after the length check fails. Return
feedback without including the input in an error or log.

[Compare ways to run identity](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).
