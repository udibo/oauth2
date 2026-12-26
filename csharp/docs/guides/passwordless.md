# Sign in by email

Configure mail delivery, a token flow store and a long-lived rate limiter
on the identity service. Return the same acknowledgement for every
address. Build links from a configured HTTPS base URL and keep them out
of analytics and access logs.

Bind a sign-in link to the browser that requested it. The nonce belongs
in a short-lived Secure, HttpOnly cookie. Pass only the public binding to
`RequestSignInLinkAsync`.

Use the [NuGet project](../quickstart.md#start-with-nuget) and replace `Program.cs` with this block.

```csharp
var browser = SignInLinkBinding.Create();
if (!SignInLinkBinding.Verify(browser.Nonce, browser.Binding))
    throw new InvalidOperationException();
```

On return, use a confirmation page and a POST so a mail preview cannot
consume the token. Pass the cookie nonce to `ConsumeSignInLinkAsync` with
`requireBinding: true` and clear the cookie. If the browser has lost its
nonce, offer another request.

For a code that can be entered on a different device use
`RequestSignInCodeAsync` and `VerifySignInCodeAsync`. Bound attempts and
delivery volume. When the service returns a verified subject, complete
[any required second factor](add-mfa.md) before starting a fresh session.
