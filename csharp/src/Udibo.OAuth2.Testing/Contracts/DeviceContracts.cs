namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>Fresh device store with two different registered users and one device client.</summary>
/// <param name="Service">Primary handle.</param>
/// <param name="OpenHandle">Returns another handle to the same data.</param>
/// <param name="Client">Device client.</param>
/// <param name="User">First approving account.</param>
/// <param name="Other">Different account competing for approval.</param>
/// <param name="Clock">Clock shared with the store.</param>
/// <example><code>
/// static async Task CheckAsync(
///     Func&lt;CancellationToken, Task&lt;DeviceFixture&lt;IClient, IUser&gt;&gt;&gt; create, CancellationToken ct)
/// {
///     foreach (var test in DeviceContracts.Cases(create))
///         if (test.SkipReason is null) await test.RunAsync(ct);
/// }
/// </code></example>
public sealed record DeviceFixture<TClient, TUser>(IDeviceAuthorizationService<TClient, TUser> Service,
    Func<IDeviceAuthorizationService<TClient, TUser>> OpenHandle, TClient Client, TUser User, TUser Other, TimeProvider Clock)
    where TClient : class, IClient where TUser : class, IUser;

/// <summary>Device store contracts for the two key namespaces and their shared state transitions.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;CancellationToken, Task&lt;DeviceFixture&lt;IClient, IUser&gt;&gt;&gt; create) =&gt;
///     DeviceContracts.Cases(create);
/// </code></example>
public static class DeviceContracts
{
    /// <summary>Creates one test per shared rule, with a fresh fixture for each execution.</summary>
    public static IReadOnlyList<ContractCase> Cases<TClient, TUser>(Func<CancellationToken, Task<DeviceFixture<TClient, TUser>>> create)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<Scenario<TClient, TUser>, Task> run) => new(tag, rule, async ct =>
        {
            var fixture = await create(ct).ConfigureAwait(false);
            if (fixture.User.Id == fixture.Other.Id) throw new ArgumentException("Provide two different accounts.", nameof(create));
            await run(new Scenario<TClient, TUser>(fixture, ct)).ConfigureAwait(false);
        });
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:device-authorization-service/generatedevicecode-generateusercode-produce-unique-strings]",
                "GenerateDeviceCode and generateUserCode produce unique strings",
                s=>s.UniqueAsync()),
            Case("[contract:device-authorization-service/save-lookup-device-code]",
                "Save + lookup by device code",
                s=>s.LookupAsync(false)),
            Case("[contract:device-authorization-service/save-lookup-user-code]",
                "Save + lookup by user code",
                s=>s.LookupAsync(true)),
            Case("[contract:device-authorization-service/getbydevicecode-getbyusercode-return-undefined-unknown]",
                "GetByDeviceCode / getByUserCode return undefined for unknown codes",
                s=>s.MissingAsync("missing")),
            Case("[contract:device-authorization-service/getbydevicecode-getbyusercode-find-nothing-by-placeholder]",
                "GetByDeviceCode / getByUserCode find nothing for the placeholder a secret prints, with an authorization saved",
                s=>s.MissingAsync(Secret.Placeholder)),
            Case("[contract:device-authorization-service/approve-marks-authorization-approving-user]",
                "Approve marks the authorization with the approving user",
                s=>s.DecideAsync(false,true)),
            Case("[contract:device-authorization-service/deny-marks-authorization-denied]",
                "Deny marks the authorization as denied",
                s=>s.DecideAsync(false,false)),
            Case("[contract:device-authorization-service/updatelastpolled-records-poll-time]",
                "UpdateLastPolled records a poll time",
                s=>s.PollAsync(false)),
            Case("[contract:device-authorization-service/revoke-answers-true-only-call]",
                "Revoke answers true only for the call that removed a live authorization",
                s=>s.ClaimAsync(false)),
            Case("[contract:device-authorization-service/revoke-device-code-clears-both]",
                "Revoke by device code clears both the device-code and user-code lookups",
                s=>s.ClaimAsync(false)),
            Case("[contract:device-authorization-service/revoke-user-code-clears-both]",
                "Revoke by user code clears both the device-code and user-code lookups",
                s=>s.ClaimAsync(true)),
            Case("[contract:device-authorization-service/revoke-answers-true-once-across]",
                "Revoke answers true once across the device-code and user-code keys of one authorization",
                s=>s.ClaimAsync(true)),
            Case("[contract:device-authorization-service/revoke-answers-true-exactly-n]",
                "Revoke answers true to exactly one of several concurrent claims",
                s=>s.RaceAsync(Race.Claim)),
            Case("[contract:device-authorization-service/revoke-user-code-consumes-device-code]",
                "Revoke by user code consumes the device code of an approved authorization",
                s=>s.ClaimAsync(true,true)),
            Case("[contract:device-authorization-service/approve-by-user-code]",
                "Approve by user code",
                s=>s.DecideAsync(true,true)),
            Case("[contract:device-authorization-service/approve-by-device-code]",
                "Approve by device code",
                s=>s.DecideAsync(false,true)),
            Case("[contract:device-authorization-service/deny-by-user-code]",
                "Deny by user code",
                s=>s.DecideAsync(true,false)),
            Case("[contract:device-authorization-service/approve-refuses-authorization-was-already]",
                "Approve refuses an authorization that was already claimed, without restoring it",
                s=>s.RefuseAsync(Prior.Claimed,true)),
            Case("[contract:device-authorization-service/deny-refuses-authorization-was-already]",
                "Deny refuses an authorization that was already claimed, without restoring it",
                s=>s.RefuseAsync(Prior.Claimed,false)),
            Case("[contract:device-authorization-service/approve-refuses-authorization-user-already]",
                "Approve refuses an authorization the user already approved, keeping the first approval",
                s=>s.RefuseAsync(Prior.Approved,true)),
            Case("[contract:device-authorization-service/approve-refuses-denied-authorization-which]",
                "Approve refuses a denied authorization, which stays denied",
                s=>s.RefuseAsync(Prior.Denied,true)),
            Case("[contract:device-authorization-service/deny-refuses-approved-authorization-which]",
                "Deny refuses an approved authorization, which stays approved",
                s=>s.RefuseAsync(Prior.Approved,false)),
            Case("[contract:device-authorization-service/approve-refuses-expired-authorization]",
                "Approve refuses an expired authorization",
                s=>s.RefuseAsync(Prior.Expired,true)),
            Case("[contract:device-authorization-service/deny-refuses-expired-authorization]",
                "Deny refuses an expired authorization",
                s=>s.RefuseAsync(Prior.Expired,false)),
            Case("[contract:device-authorization-service/approve-takes-effect-exactly-n]",
                "Approve takes effect for exactly one of several concurrent approvals",
                s=>s.RaceAsync(Race.Approve)),
            Case("[contract:device-authorization-service/approve-racing-claim-never-restores]",
                "Approve racing a claim never restores the claimed authorization",
                s=>s.RaceAsync(Race.Both)),
            Case("[contract:device-authorization-service/updatelastpolled-by-device-code]",
                "UpdateLastPolled by device code stores the interval it is given",
                s=>s.PollAsync(true))
        ]);
    }

    private enum Race { Claim, Approve, Both }
    private enum Prior { Claimed, Approved, Denied, Expired }

    private sealed class Scenario<TClient, TUser>(DeviceFixture<TClient, TUser> fixture, CancellationToken ct)
        where TClient : class, IClient where TUser : class, IUser
    {
        private IDeviceAuthorizationService<TClient, TUser> Store => fixture.Service;
        private static void Check(bool condition)
        {
            if (!condition) throw new InvalidOperationException("Unexpected device authorization state.");
        }

        private async Task<DeviceAuthorization<TClient, TUser>> NewAsync(bool expired = false)
        {
            var device = await Store.GenerateDeviceCodeAsync(fixture.Client, cancellationToken: ct).ConfigureAwait(false);
            var user = await Store.GenerateUserCodeAsync(fixture.Client, cancellationToken: ct).ConfigureAwait(false);
            var expires = expired ? fixture.Clock.GetUtcNow().AddSeconds(-1) :
                await Store.ExpiresAtAsync(fixture.Client, cancellationToken: ct).ConfigureAwait(false);
            return new(device, user, expires, fixture.Client, Store.Interval);
        }

        internal async Task UniqueAsync()
        {
            var a = await NewAsync().ConfigureAwait(false);
            var b = await NewAsync().ConfigureAwait(false);
            Check(a.DeviceCode.Expose().Length > 0 && b.DeviceCode.Expose().Length > 0 && !a.DeviceCode.Matches(b.DeviceCode));
            Check(a.UserCode.Expose().Length > 0 && b.UserCode.Expose().Length > 0 && !a.UserCode.Matches(b.UserCode));
        }

        private async Task<(DeviceAuthorizationKey Device, DeviceAuthorizationKey User)> SaveAsync(bool expired = false)
        {
            var auth = await NewAsync(expired).ConfigureAwait(false);
            await Store.SaveAsync(auth, ct).ConfigureAwait(false);
            var device = await Store.GetByDeviceCodeAsync(auth.DeviceCode.Expose(), ct).ConfigureAwait(false);
            var user = await Store.GetByUserCodeAsync(auth.UserCode.Expose(), ct).ConfigureAwait(false);
            Check(device != null && device.DeviceCode.Matches(auth.DeviceCode) && device.Client.Id == fixture.Client.Id);
            Check(user != null && user.UserCode.Matches(auth.UserCode) && user.Client.Id == fixture.Client.Id);
            return (DeviceAuthorizationKey.ByDeviceCode(device!.DeviceCode), DeviceAuthorizationKey.ByUserCode(user!.UserCode));
        }

        internal async Task LookupAsync(bool byUser)
        {
            var keys = await SaveAsync().ConfigureAwait(false);
            Check(byUser ? keys.User.IsUserCode : !keys.Device.IsUserCode);
        }

        internal async Task MissingAsync(string code)
        {
            if (code == Secret.Placeholder) await SaveAsync().ConfigureAwait(false);
            Check(await Store.GetByDeviceCodeAsync(code, ct).ConfigureAwait(false) == null);
            Check(await Store.GetByUserCodeAsync(code, ct).ConfigureAwait(false) == null);
        }

        private async Task GoneAsync((DeviceAuthorizationKey Device, DeviceAuthorizationKey User) keys)
        {
            Check(await Store.GetByDeviceCodeAsync(keys.Device.Code.Expose(), ct).ConfigureAwait(false) == null);
            Check(await Store.GetByUserCodeAsync(keys.User.Code.Expose(), ct).ConfigureAwait(false) == null);
        }

        internal async Task DecideAsync(bool byUser, bool approve)
        {
            var keys = await SaveAsync().ConfigureAwait(false);
            var key = byUser ? keys.User : keys.Device;
            var result = approve ? await Store.ApproveAsync(key, fixture.User, cancellationToken: ct).ConfigureAwait(false)
                : await Store.DenyAsync(key, ct).ConfigureAwait(false);
            var byDevice = await Store.GetByDeviceCodeAsync(keys.Device.Code.Expose(), ct).ConfigureAwait(false);
            var byHuman = await Store.GetByUserCodeAsync(keys.User.Code.Expose(), ct).ConfigureAwait(false);
            foreach (var item in new[] { result, byDevice, byHuman })
                Check(item != null && item.Authorized == approve && item.Denied != approve && item.User?.Id == (approve ? fixture.User.Id : null));
        }

        internal async Task PollAsync(bool slower)
        {
            var keys = await SaveAsync().ConfigureAwait(false);
            var interval = slower ? Store.Interval + TimeSpan.FromSeconds(5) : Store.Interval;
            var result = await Store.UpdateLastPolledAsync(keys.Device, interval, ct).ConfigureAwait(false);
            var read = await Store.GetByDeviceCodeAsync(keys.Device.Code.Expose(), ct).ConfigureAwait(false);
            Check(result.LastPolled != null && result.Interval == interval && read?.LastPolled != null && read.Interval == interval);
        }

        internal async Task ClaimAsync(bool byUser, bool approved = false)
        {
            var keys = await SaveAsync().ConfigureAwait(false);
            if (approved) await Store.ApproveAsync(keys.User, fixture.User, cancellationToken: ct).ConfigureAwait(false);
            Check(await Store.RevokeAsync(byUser ? keys.User : keys.Device, ct).ConfigureAwait(false));
            Check(!await Store.RevokeAsync(keys.Device, ct).ConfigureAwait(false));
            Check(!await Store.RevokeAsync(keys.User, ct).ConfigureAwait(false));
            await GoneAsync(keys).ConfigureAwait(false);
        }

        internal async Task RefuseAsync(Prior prior, bool approve)
        {
            var keys = await SaveAsync(prior == Prior.Expired).ConfigureAwait(false);
            if (prior == Prior.Claimed) Check(await Store.RevokeAsync(keys.Device, ct).ConfigureAwait(false));
            if (prior == Prior.Approved) await Store.ApproveAsync(keys.User, fixture.User, cancellationToken: ct).ConfigureAwait(false);
            if (prior == Prior.Denied) await Store.DenyAsync(keys.User, ct).ConfigureAwait(false);
            bool refused = false;
            try
            {
                if (approve) await Store.ApproveAsync(keys.User, fixture.Other, cancellationToken: ct).ConfigureAwait(false);
                else await Store.DenyAsync(keys.User, ct).ConfigureAwait(false);
            }
            catch (InvalidOperationException) { refused = true; }
            catch (OAuth2Exception e) when (e.Status < 500) { refused = true; }
            Check(refused);
            if (prior == Prior.Claimed) await GoneAsync(keys).ConfigureAwait(false);
            else
            {
                var entry = await Store.GetByDeviceCodeAsync(keys.Device.Code.Expose(), ct).ConfigureAwait(false);
                if (entry == null && prior == Prior.Expired) return;
                Check(entry != null && entry.Denied == (prior == Prior.Denied) && entry.User?.Id == (prior == Prior.Approved ? fixture.User.Id : null));
            }
        }

        internal async Task RaceAsync(Race mode)
        {
            for (int round = 0; round < (mode == Race.Both ? 4 : 3); round++)
            {
                var keys = await SaveAsync().ConfigureAwait(false);
                int arrived = 0, claims = 0, approvals = 0;
                string? winner = null;
                var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                var options = new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = ct };
                await Parallel.ForEachAsync(Enumerable.Range(0, 8), options, async (i, token) =>
                {
                    var handle = fixture.OpenHandle();
                    bool claim = mode == Race.Claim || mode == Race.Both && i >= 4;
                    var key = mode == Race.Both ? (claim ? keys.Device : keys.User) :
                        (round == 0 || round == 2 && i % 2 == 0 ? keys.Device : keys.User);
                    if (Interlocked.Increment(ref arrived) == 8) start.SetResult();
                    await start.Task.WaitAsync(token).ConfigureAwait(false);
                    if (claim)
                    {
                        if (mode == Race.Both && round == 1) await Task.CompletedTask.ConfigureAwait(ConfigureAwaitOptions.ForceYielding);
                        if (mode == Race.Both && round > 1) await Task.Delay(round == 2 ? 1 : 3, token).ConfigureAwait(false);
                        if (await handle.RevokeAsync(key, token).ConfigureAwait(false)) Interlocked.Increment(ref claims);
                    }
                    else
                    {
                        var person = i % 4 < 2 ? fixture.User : fixture.Other;
                        DeviceAuthorization<TClient, TUser> response;
                        try { response = await handle.ApproveAsync(key, person, cancellationToken: token).ConfigureAwait(false); }
                        catch (InvalidOperationException) { return; }
                        catch (OAuth2Exception e) when (e.Status < 500) { return; }
                        Check(response.Authorized && !response.Denied && response.User?.Id == person.Id);
                        Interlocked.Increment(ref approvals);
                        Interlocked.Exchange(ref winner, person.Id);
                    }
                }).ConfigureAwait(false);
                Check(approvals <= 1);
                if (mode == Race.Approve)
                {
                    var saved = await Store.GetByDeviceCodeAsync(keys.Device.Code.Expose(), ct).ConfigureAwait(false);
                    Check(approvals == 1 && saved is { Authorized: true, Denied: false } && saved.User?.Id == winner);
                }
                else
                {
                    Check(claims == 1);
                    await GoneAsync(keys).ConfigureAwait(false);
                }
            }
        }
    }
}
