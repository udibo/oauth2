using System.Text.Json.Serialization;

namespace Udibo.OAuth2;

/// <summary>Why the client cleared its local session.</summary>
/// <example><code>
/// static bool UserInitiated(ClientEventArgs args) =&gt;
///     args is ClientEventArgs.LoggedOut { Reason: LogoutReason.User };
/// </code></example>
public enum LogoutReason
{
    /// <summary>The caller requested logout.</summary>
    User,
    /// <summary>The issuer refused the active refresh grant and no newer grant was stored.</summary>
    InvalidGrant
}

#pragma warning disable CA1034 // Qualify the closed set of notification cases with their parent type.
/// <summary>Notifications belong to the shared operation, independent of the number of waiters.
/// Restoring from a refresh credential emits TokenRefreshed followed by Authenticated.</summary>
/// <example><code>
/// static bool TokensChanged(ClientEventArgs args) =&gt;
///     args is ClientEventArgs.Authenticated or ClientEventArgs.TokenRefreshed;
/// </code></example>
public abstract class ClientEventArgs : EventArgs
{
    private ClientEventArgs() { }

    /// <summary>Newly stored sign-in, including restoration from a refresh credential alone.</summary>
    /// <example><code>
    /// static bool TokensChanged(ClientEventArgs args) =&gt;
    ///     args is ClientEventArgs.Authenticated or ClientEventArgs.TokenRefreshed;
    /// </code></example>
    public sealed class Authenticated : ClientEventArgs
    {
        internal Authenticated(TokenBundle tokens) => Tokens = tokens;
        /// <summary>Private credentials committed to the session.</summary>
        [JsonIgnore] public TokenBundle Tokens { get; }
    }

    /// <summary>A refresh exchange committed replacement credentials.</summary>
    /// <example><code>
    /// static bool TokensChanged(ClientEventArgs args) =&gt;
    ///     args is ClientEventArgs.Authenticated or ClientEventArgs.TokenRefreshed;
    /// </code></example>
    public sealed class TokenRefreshed : ClientEventArgs
    {
        internal TokenRefreshed(TokenBundle tokens) => Tokens = tokens;
        /// <summary>Private replacement credentials.</summary>
        [JsonIgnore] public TokenBundle Tokens { get; }
    }

    /// <summary>The local session has ended.</summary>
    /// <example><code>
    /// static bool UserInitiated(ClientEventArgs args) =&gt;
    ///     args is ClientEventArgs.LoggedOut { Reason: LogoutReason.User };
    /// </code></example>
    public sealed class LoggedOut : ClientEventArgs
    {
        internal LoggedOut(LogoutReason reason) => Reason = reason;
        /// <summary>Cause of the local logout.</summary>
        public LogoutReason Reason { get; }
    }

    /// <summary>Authorization or refresh failed.</summary>
    /// <example><code>
    /// static bool Failed(ClientEventArgs args) =&gt; args is ClientEventArgs.Failed;
    /// </code></example>
    public sealed class Failed : ClientEventArgs
    {
        internal Failed(Exception error) => Error = error;
        /// <summary>Original failure for the application. It may contain private information.</summary>
        [JsonIgnore] public Exception Error { get; }
    }
}

#pragma warning restore CA1034

public sealed partial class DirectClient
{
    /// <summary>Subscribe to authentication, refresh, logout and error notifications. Handlers run
    /// synchronously in subscription order, outside storage locks. Do not block on client tasks
    /// inside a handler. Synchronous handler exceptions do not affect the operation or subsequent listeners.</summary>
    public event EventHandler<ClientEventArgs>? SessionChanged;

    /// <summary>Observe <see cref="SessionChanged"/> until the returned subscription is disposed.
    /// Disposal removes only this registration. A notification already in progress may still arrive.</summary>
    /// <example><code>
    /// static IDisposable Observe(DirectClient client) =&gt; client.Subscribe((sender, args) =&gt; Console.WriteLine(args.GetType().Name));
    /// </code></example>
    public IDisposable Subscribe(EventHandler<ClientEventArgs> handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        EventHandler<ClientEventArgs> listener = (sender, args) => handler(sender, args);
        var subscription = new Subscription(() => SessionChanged -= listener);
        SessionChanged += listener;
        return subscription;
    }

    private sealed class Subscription(Action unsubscribe) : IDisposable
    {
        private Action? remove = unsubscribe;

        public void Dispose() => Interlocked.Exchange(ref remove, null)?.Invoke();
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Isolate each observer from the operation and the other observers.")]
    private void Notify(ClientEventArgs args)
    {
        foreach (var handler in Delegate.EnumerateInvocationList(SessionChanged))
        {
            try { handler(this, args); }
            catch (Exception) { }
        }
    }
}
