namespace Udibo.OAuth2.Tests;

internal sealed class PausedUsers<TUser> : IUserService<TUser> where TUser : class, IUser
{
    public TaskCompletionSource<TUser?> Found { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public Task<TUser?> GetAsync(string id, CancellationToken cancellationToken = default) => Found.Task.WaitAsync(cancellationToken);
    public Task<TUser?> GetAuthenticatedAsync(string username, string password, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException();
}
