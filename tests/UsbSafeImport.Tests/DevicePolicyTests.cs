using System;
using System.Collections.Generic;
using UsbSafeImport.Contracts;
using UsbSafeImport.Core.Devices;
using UsbSafeImport.Core.Policy;
using Xunit;

namespace UsbSafeImport.Tests;

public sealed class DevicePolicyTests
{
    [Fact]
    public void StableUsbDevice_ProducesDeterministicHash()
    {
        var dev1 = new UsbDeviceInfo { PnpInstanceId = @"USB\VID_0781&PID_5583\4C530001231109114203", IsStorage = true };
        var dev2 = new UsbDeviceInfo { PnpInstanceId = @"USB\VID_0781&PID_5583\4C530001231109114203", IsStorage = true };

        DeviceIdentityService.PopulateIdentity(dev1);
        DeviceIdentityService.PopulateIdentity(dev2);

        Assert.True(dev1.HasStableIdentity);
        Assert.Equal("0781", dev1.Vid);
        Assert.Equal("5583", dev1.Pid);
        Assert.Equal(dev1.DeviceHash, dev2.DeviceHash);
    }

    [Fact]
    public void UnstableSerial_IsFlaggedAndRequiresPerSessionConfirmation()
    {
        var dev = new UsbDeviceInfo
        {
            PnpInstanceId = @"USB\VID_1234&PID_ABCD\6&1A2B3C4D&0&2",
            FriendlyName = "Cheap USB No Serial",
            IsStorage = true
        };
        DeviceIdentityService.PopulateIdentity(dev);

        Assert.False(dev.HasStableIdentity);
        Assert.StartsWith("UNSTABLE-", dev.DeviceHash);

        var engine = new DevicePolicyEngine();
        var evalBefore = engine.EvaluateDevice(dev, new Dictionary<string, DevicePolicyRecord>(), Array.Empty<BaselineDeviceEntry>(), new GlobalSecurityConfig());
        Assert.Equal(DevicePolicyAction.Block, evalBefore.IntendedAction);
        Assert.False(evalBefore.CanImportFiles);
        Assert.True(evalBefore.ShouldTriggerUnknownUsbAlert);

        engine.GrantSessionApproval(dev.DeviceHash);
        var evalAfter = engine.EvaluateDevice(dev, new Dictionary<string, DevicePolicyRecord>(), Array.Empty<BaselineDeviceEntry>(), new GlobalSecurityConfig());
        Assert.Equal(DeviceTrustState.ApprovedOnce, evalAfter.TrustState);
        Assert.Equal(DevicePolicyAction.Allow, evalAfter.IntendedAction);
        Assert.True(evalAfter.CanImportFiles);
    }

    [Fact]
    public void StrictCompositeMode_RejectsUnapprovedCompositeHidStorageDevice()
    {
        var composite = new UsbDeviceInfo
        {
            PnpInstanceId = @"USB\VID_0951&PID_1666\BADUSB9999",
            FriendlyName = "Suspicious Composite Drive",
            IsStorage = true,
            IsHid = true,
            IsComposite = true
        };
        var engine = new DevicePolicyEngine();
        var cfg = new GlobalSecurityConfig { StrictRejectUnapprovedComposite = true };

        var eval = engine.EvaluateDevice(composite, new Dictionary<string, DevicePolicyRecord>(), Array.Empty<BaselineDeviceEntry>(), cfg);

        Assert.Equal(DevicePolicyAction.Reject, eval.IntendedAction);
        Assert.False(eval.CanImportFiles);
        Assert.True(eval.ShouldTriggerUnknownUsbAlert);
    }

    [Fact]
    public void BaselineAntiLockout_RejectsMissingEssentialDevicesAndAcceptsCompleteBaseline()
    {
        var engine = new DevicePolicyEngine();

        var incomplete = new[]
        {
            new BaselineDeviceEntry { PnpInstanceId = "USB\\ROOT_HUB30\\1", Category = "Hub", FriendlyName = "Root Hub" }
        };
        var failCheck = engine.ValidateBaselineBeforeDefaultDeny(incomplete);
        Assert.False(failCheck.IsSafeForDefaultDeny);

        var complete = new[]
        {
            new BaselineDeviceEntry { PnpInstanceId = "USB\\ROOT_HUB30\\1", Category = "Hub", FriendlyName = "Root Hub" },
            new BaselineDeviceEntry { PnpInstanceId = "HID\\VID_046D&PID_C52B\\1", Category = "Keyboard", FriendlyName = "USB Keyboard" }
        };
        var passCheck = engine.ValidateBaselineBeforeDefaultDeny(complete);
        Assert.True(passCheck.IsSafeForDefaultDeny);
        Assert.Equal(2, passCheck.ProtectedCount);
    }
}
