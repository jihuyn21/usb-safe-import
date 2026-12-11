using System;
using System.Collections.Generic;
using System.Linq;
using System.Management;
using UsbSafeImport.Contracts;

namespace UsbSafeImport.Core.Devices;

public interface IDeviceDiscoveryProvider
{
    List<UsbDeviceInfo> DiscoverUsbStorageAndCompositeDevices();
    List<UsbDeviceNode> BuildUsbAndHidTree();
    List<BaselineDeviceEntry> DiscoverEssentialBaselineDevices(string approver = "SystemDiscovery");
    void AddSimulatedDevice(UsbDeviceInfo device);
    bool RemoveSimulatedDevice(string deviceHash);
    List<UsbDeviceInfo> GetSimulatedDevices();
    void ClearSimulatedDevices();
}

public sealed class WindowsDeviceDiscoveryProvider : IDeviceDiscoveryProvider
{
    private readonly List<UsbDeviceInfo> _simulatedDevices = new();
    private readonly object _simLock = new();

    public void AddSimulatedDevice(UsbDeviceInfo device)
    {
        DeviceIdentityService.PopulateIdentity(device);
        device.IsSimulated = true;
        device.DetectedUtc = DateTime.UtcNow;
        lock (_simLock)
        {
            _simulatedDevices.RemoveAll(d => string.Equals(d.DeviceHash, device.DeviceHash, StringComparison.OrdinalIgnoreCase));
            _simulatedDevices.Add(device);
        }
    }

    public bool RemoveSimulatedDevice(string deviceHash)
    {
        lock (_simLock)
        {
            return _simulatedDevices.RemoveAll(d => string.Equals(d.DeviceHash, deviceHash, StringComparison.OrdinalIgnoreCase)) > 0;
        }
    }

    public List<UsbDeviceInfo> GetSimulatedDevices()
    {
        lock (_simLock)
        {
            return _simulatedDevices.ToList();
        }
    }

    public void ClearSimulatedDevices()
    {
        lock (_simLock)
        {
            _simulatedDevices.Clear();
        }
    }

    public List<UsbDeviceInfo> DiscoverUsbStorageAndCompositeDevices()
    {
        var results = new List<UsbDeviceInfo>();

        try
        {
            var pnpMap = LoadPnpUsbEntities();

            using var diskSearcher = new ManagementObjectSearcher("SELECT DeviceID, PNPDeviceID, Model, Caption, SerialNumber, InterfaceType FROM Win32_DiskDrive WHERE InterfaceType='USB'");
            foreach (ManagementObject disk in diskSearcher.Get())
            {
                var pnpId = disk["PNPDeviceID"]?.ToString() ?? string.Empty;
                var model = disk["Model"]?.ToString() ?? disk["Caption"]?.ToString() ?? "USB Storage Drive";
                var serial = disk["SerialNumber"]?.ToString() ?? string.Empty;
                var deviceId = disk["DeviceID"]?.ToString() ?? string.Empty;

                var driveLetters = ResolveDriveLettersForDisk(deviceId);

                var info = new UsbDeviceInfo
                {
                    PnpInstanceId = pnpId,
                    FriendlyName = model.Trim(),
                    Description = disk["Caption"]?.ToString() ?? model,
                    SerialNumber = serial.Trim(),
                    DeviceClass = "DiskDrive",
                    DriveLetters = driveLetters,
                    IsStorage = true,
                    DetectedUtc = DateTime.UtcNow
                };

                // Try enriching VID/PID and composite children from matching USB PnP entities
                EnrichFromPnpMap(info, pnpMap);
                DeviceIdentityService.PopulateIdentity(info);
                results.Add(info);
            }
        }
        catch
        {
            // Fallback to DriveInfo removable drives if WMI is restricted
            try
            {
                foreach (var drive in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Removable && d.IsReady))
                {
                    var fallback = new UsbDeviceInfo
                    {
                        PnpInstanceId = $"USBSTOR\\REMOVABLE\\{drive.Name.TrimEnd('\\')}",
                        FriendlyName = string.IsNullOrWhiteSpace(drive.VolumeLabel) ? $"USB Drive ({drive.Name})" : $"{drive.VolumeLabel} ({drive.Name})",
                        Description = $"Removable Drive {drive.DriveFormat}",
                        DeviceClass = "DiskDrive",
                        DriveLetters = new List<string> { drive.Name },
                        IsStorage = true,
                        DetectedUtc = DateTime.UtcNow
                    };
                    DeviceIdentityService.PopulateIdentity(fallback);
                    results.Add(fallback);
                }
            }
            catch
            {
                // Ignore if drive enumeration fails in restricted environments
            }
        }

        // Merge simulated devices (for demo/testing unknown USB & composite scenarios)
        lock (_simLock)
        {
            results.AddRange(_simulatedDevices);
        }

        return results;
    }

    public List<UsbDeviceNode> BuildUsbAndHidTree()
    {
        var rootNodes = new List<UsbDeviceNode>();

        try
        {
            var controllers = new UsbDeviceNode
            {
                PnpInstanceId = "ROOT\\USB_CONTROLLERS",
                FriendlyName = "Bộ điều khiển & Hub USB (Host Controllers / Hubs)",
                DeviceClass = "USB",
                IsHubOrController = true,
                Status = "OK"
            };
            var storageGroup = new UsbDeviceNode
            {
                PnpInstanceId = "ROOT\\USB_STORAGE",
                FriendlyName = "Thiết bị lưu trữ USB (Mass Storage / USBSTOR)",
                DeviceClass = "DiskDrive",
                IsStorage = true,
                Status = "OK"
            };
            var hidGroup = new UsbDeviceNode
            {
                PnpInstanceId = "ROOT\\HID_INPUT",
                FriendlyName = "Thiết bị HID (Bàn phím, Chuột, Giao diện điều khiển)",
                DeviceClass = "HIDClass",
                IsHid = true,
                Status = "OK"
            };

            using var searcher = new ManagementObjectSearcher(
                "SELECT PNPDeviceID, Name, Description, PNPClass, ClassGuid, Status FROM Win32_PnPEntity " +
                "WHERE PNPDeviceID LIKE 'USB%' OR PNPDeviceID LIKE 'HID%' OR PNPClass='Keyboard' OR PNPClass='Mouse' OR PNPClass='USB'");

            foreach (ManagementObject obj in searcher.Get())
            {
                var pnpId = obj["PNPDeviceID"]?.ToString() ?? string.Empty;
                var name = obj["Name"]?.ToString() ?? obj["Description"]?.ToString() ?? pnpId;
                var pnpClass = obj["PNPClass"]?.ToString() ?? string.Empty;
                var classGuid = obj["ClassGuid"]?.ToString() ?? string.Empty;
                var status = obj["Status"]?.ToString() ?? "Unknown";

                bool isHid = pnpClass.Equals("HIDClass", StringComparison.OrdinalIgnoreCase)
                             || pnpClass.Equals("Keyboard", StringComparison.OrdinalIgnoreCase)
                             || pnpClass.Equals("Mouse", StringComparison.OrdinalIgnoreCase)
                             || pnpId.StartsWith("HID\\", StringComparison.OrdinalIgnoreCase);

                bool isStorage = pnpId.StartsWith("USBSTOR\\", StringComparison.OrdinalIgnoreCase)
                                 || name.Contains("Mass Storage", StringComparison.OrdinalIgnoreCase)
                                 || pnpClass.Equals("DiskDrive", StringComparison.OrdinalIgnoreCase);

                bool isHub = name.Contains("Hub", StringComparison.OrdinalIgnoreCase)
                             || name.Contains("Host Controller", StringComparison.OrdinalIgnoreCase)
                             || pnpId.Contains("ROOT_HUB", StringComparison.OrdinalIgnoreCase);

                var node = new UsbDeviceNode
                {
                    PnpInstanceId = pnpId,
                    FriendlyName = name,
                    DeviceClass = pnpClass,
                    ClassGuid = classGuid,
                    Status = status,
                    IsHid = isHid,
                    IsStorage = isStorage,
                    IsHubOrController = isHub
                };

                if (isHub)
                    controllers.Children.Add(node);
                else if (isStorage)
                    storageGroup.Children.Add(node);
                else if (isHid)
                    hidGroup.Children.Add(node);
                else
                    controllers.Children.Add(node);
            }

            rootNodes.Add(controllers);
            rootNodes.Add(storageGroup);
            rootNodes.Add(hidGroup);
        }
        catch
        {
            // Keep graceful empty tree if WMI restricted
        }

        // Also append simulated devices to the tree so composite children are visible
        lock (_simLock)
        {
            if (_simulatedDevices.Count > 0)
            {
                var simRoot = new UsbDeviceNode
                {
                    PnpInstanceId = "ROOT\\SIMULATED_USB",
                    FriendlyName = "Thiết bị USB mô phỏng kiểm thử (Test / Demo)",
                    DeviceClass = "USB",
                    Status = "OK"
                };

                foreach (var sim in _simulatedDevices)
                {
                    var node = new UsbDeviceNode
                    {
                        PnpInstanceId = sim.PnpInstanceId,
                        FriendlyName = sim.FriendlyName + (sim.IsComposite ? " [Composite: Storage + HID]" : ""),
                        DeviceClass = sim.DeviceClass,
                        Status = "Simulated",
                        IsStorage = sim.IsStorage,
                        IsHid = sim.IsHid,
                        Children = sim.Children.ToList()
                    };
                    simRoot.Children.Add(node);
                }

                rootNodes.Add(simRoot);
            }
        }

        return rootNodes;
    }

    public List<BaselineDeviceEntry> DiscoverEssentialBaselineDevices(string approver = "SystemDiscovery")
    {
        var baseline = new List<BaselineDeviceEntry>();

        try
        {
            using var searcher = new ManagementObjectSearcher(
                "SELECT PNPDeviceID, Name, PNPClass, HardwareID FROM Win32_PnPEntity " +
                "WHERE PNPClass='Keyboard' OR PNPClass='Mouse' OR PNPClass='USB' OR PNPClass='HIDClass'");

            foreach (ManagementObject obj in searcher.Get())
            {
                var pnpId = obj["PNPDeviceID"]?.ToString() ?? string.Empty;
                var name = obj["Name"]?.ToString() ?? pnpId;
                var pnpClass = obj["PNPClass"]?.ToString() ?? string.Empty;
                var hwIds = obj["HardwareID"] as string[];
                var primaryHwId = hwIds != null && hwIds.Length > 0 ? hwIds[0] : pnpId;

                string? category = null;
                if (name.Contains("Host Controller", StringComparison.OrdinalIgnoreCase) || pnpId.StartsWith("PCI\\", StringComparison.OrdinalIgnoreCase))
                    category = "HostController";
                else if (name.Contains("Root Hub", StringComparison.OrdinalIgnoreCase) || name.Contains("Generic USB Hub", StringComparison.OrdinalIgnoreCase) || name.Contains("Hub", StringComparison.OrdinalIgnoreCase))
                    category = "Hub";
                else if (pnpClass.Equals("Keyboard", StringComparison.OrdinalIgnoreCase) || name.Contains("Keyboard", StringComparison.OrdinalIgnoreCase))
                    category = "Keyboard";
                else if (pnpClass.Equals("Mouse", StringComparison.OrdinalIgnoreCase) || name.Contains("Mouse", StringComparison.OrdinalIgnoreCase) || name.Contains("Touchpad", StringComparison.OrdinalIgnoreCase))
                    category = "Mouse";

                if (category != null)
                {
                    baseline.Add(new BaselineDeviceEntry
                    {
                        PnpInstanceId = pnpId,
                        HardwareId = primaryHwId,
                        DeviceClass = pnpClass,
                        FriendlyName = name,
                        Category = category,
                        ApprovedBy = approver,
                        ApprovedUtc = DateTime.UtcNow
                    });
                }
            }
        }
        catch
        {
            // Ignore in restricted environments
        }

        return baseline
            .GroupBy(b => b.PnpInstanceId, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();
    }

    private static List<string> ResolveDriveLettersForDisk(string diskDeviceId)
    {
        var letters = new List<string>();
        if (string.IsNullOrWhiteSpace(diskDeviceId))
            return letters;

        try
        {
            var escaped = diskDeviceId.Replace("\\", "\\\\");
            using var partSearcher = new ManagementObjectSearcher($"ASSOCIATORS OF {{Win32_DiskDrive.DeviceID='{escaped}'}} WHERE AssocClass=Win32_DiskDriveToDiskPartition");
            foreach (ManagementObject partition in partSearcher.Get())
            {
                var partId = partition["DeviceID"]?.ToString();
                if (string.IsNullOrWhiteSpace(partId)) continue;

                using var logicalSearcher = new ManagementObjectSearcher($"ASSOCIATORS OF {{Win32_DiskPartition.DeviceID='{partId}'}} WHERE AssocClass=Win32_LogicalDiskToPartition");
                foreach (ManagementObject logical in logicalSearcher.Get())
                {
                    var name = logical["DeviceID"]?.ToString();
                    if (!string.IsNullOrWhiteSpace(name))
                    {
                        letters.Add(name.EndsWith('\\') ? name : name + "\\");
                    }
                }
            }
        }
        catch
        {
            // Ignore mapping errors
        }

        return letters;
    }

    private static List<(string PnpId, string Name, string Class)> LoadPnpUsbEntities()
    {
        var list = new List<(string, string, string)>();
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT PNPDeviceID, Name, PNPClass FROM Win32_PnPEntity WHERE PNPDeviceID LIKE 'USB%'");
            foreach (ManagementObject obj in searcher.Get())
            {
                list.Add((
                    obj["PNPDeviceID"]?.ToString() ?? string.Empty,
                    obj["Name"]?.ToString() ?? string.Empty,
                    obj["PNPClass"]?.ToString() ?? string.Empty
                ));
            }
        }
        catch
        {
            // Ignore
        }
        return list;
    }

    private static void EnrichFromPnpMap(UsbDeviceInfo info, List<(string PnpId, string Name, string Class)> pnpEntities)
    {
        var parsed = DeviceIdentityService.ParsePnpInstanceId(info.PnpInstanceId, info.SerialNumber);
        var serialToMatch = parsed.Serial;

        if (string.IsNullOrWhiteSpace(serialToMatch))
            return;

        var matching = pnpEntities
            .Where(e => e.PnpId.Contains(serialToMatch, StringComparison.OrdinalIgnoreCase) &&
                        e.PnpId.Contains("VID_", StringComparison.OrdinalIgnoreCase))
            .ToList();

        if (matching.Count > 0)
        {
            var first = matching[0];
            var p = DeviceIdentityService.ParsePnpInstanceId(first.PnpId, serialToMatch);
            if (!string.IsNullOrWhiteSpace(p.Vid)) info.Vid = p.Vid;
            if (!string.IsNullOrWhiteSpace(p.Pid)) info.Pid = p.Pid;
            info.ParentPnpId = first.PnpId;

            if (matching.Any(m => m.Name.Contains("Composite", StringComparison.OrdinalIgnoreCase) || m.PnpId.Contains("MI_", StringComparison.OrdinalIgnoreCase)))
            {
                info.IsComposite = true;
            }

            foreach (var m in matching)
            {
                info.Children.Add(new UsbDeviceNode
                {
                    PnpInstanceId = m.PnpId,
                    FriendlyName = m.Name,
                    DeviceClass = m.Class,
                    IsHid = m.Class.Contains("HID", StringComparison.OrdinalIgnoreCase) || m.Name.Contains("HID", StringComparison.OrdinalIgnoreCase),
                    IsStorage = m.Name.Contains("Mass Storage", StringComparison.OrdinalIgnoreCase) || m.PnpId.StartsWith("USBSTOR", StringComparison.OrdinalIgnoreCase),
                    Status = "OK"
                });
            }
        }
    }
}
