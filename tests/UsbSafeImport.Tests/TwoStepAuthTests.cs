using System;
using UsbSafeImport.Core.Auth;
using Xunit;

namespace UsbSafeImport.Tests;

public sealed class TwoStepAuthTests
{
    [Fact]
    public void PasswordService_SaltedPbkdf2_LocksOutAfterMaxFailures_AndRecoversForAdmin()
    {
        var svc = new AppPasswordService();
        var cred = svc.CreateCredential("StrongPass!99");

        Assert.NotEqual("StrongPass!99", cred.HashBase64);
        Assert.True(svc.VerifyPassword(cred, "StrongPass!99").Success);

        // Trigger 5 consecutive failures -> lockout
        PasswordVerifyResult last = null!;
        for (int i = 0; i < AppPasswordService.MaxFailedAttempts; i++)
            last = svc.VerifyPassword(cred, "WrongPassword");

        Assert.False(last.Success);
        Assert.True(last.IsLockedOut);

        // Even correct password is rejected while locked out
        var lockedAttempt = svc.VerifyPassword(cred, "StrongPass!99");
        Assert.False(lockedAttempt.Success);
        Assert.True(lockedAttempt.IsLockedOut);

        // Non-admin recovery fails; Windows admin recovery succeeds
        Assert.False(svc.RecoverByWindowsAdmin(cred, "NewAdmin#2026", overrideIsAdmin: false));
        Assert.True(svc.RecoverByWindowsAdmin(cred, "NewAdmin#2026", overrideIsAdmin: true));
        Assert.True(svc.VerifyPassword(cred, "NewAdmin#2026").Success);
    }

    [Fact]
    public void TwoStepChallengeBroker_EnforcesBindingAndBlocksReplay()
    {
        var broker = new TwoStepChallengeBroker("unit-test-secret");
        var proof = broker.IssueProof(
            operation: "ApplyDevicePolicy",
            targetDeviceId: "DEV_HASH_1",
            approverIdentity: "CORP\\admin",
            windowsHelloVerified: true,
            windowsHelloStatus: "Verified",
            appPasswordVerified: true);

        // Wrong operation rejected
        var wrongOp = broker.VerifyAndConsume(proof, "RollbackPolicy", "DEV_HASH_1");
        Assert.False(wrongOp.Valid);

        // Wrong target device rejected
        var wrongDev = broker.VerifyAndConsume(proof, "ApplyDevicePolicy", "DEV_HASH_OTHER");
        Assert.False(wrongDev.Valid);

        // Missing proof rejected
        Assert.False(broker.VerifyAndConsume(null, "ApplyDevicePolicy", "DEV_HASH_1").Valid);

        // First valid consumption succeeds
        var first = broker.VerifyAndConsume(proof, "ApplyDevicePolicy", "DEV_HASH_1");
        Assert.True(first.Valid);

        // Replay of the exact same nonce is REJECTED!
        var replay = broker.VerifyAndConsume(proof, "ApplyDevicePolicy", "DEV_HASH_1");
        Assert.False(replay.Valid);
        Assert.Contains("Replay", replay.Reason, StringComparison.OrdinalIgnoreCase);
    }
}
