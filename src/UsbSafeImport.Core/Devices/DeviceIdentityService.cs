using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using UsbSafeImport.Contracts;

namespace UsbSafeImport.Core.Devices;

public static class DeviceIdentityService
{
    private static readonly Regex VidRegex = new(@"VID_([0-9A-Fa-f]{4})", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex PidRegex = new(@"PID_([0-9A-Fa-f]{4})", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public static (string Vid, string Pid, string Serial, bool HasStableIdentity) ParsePnpInstanceId(string? pnpInstanceId, string? explicitSerial = null)
    {
        var id = pnpInstanceId ?? string.Empty;
        var vidMatch = VidRegex.Match(id);
        var pidMatch = PidRegex.Match(id);

        var vid = vidMatch.Success ? vidMatch.Groups[1].Value.ToUpperInvariant() : string.Empty;
        var pid = pidMatch.Success ? pidMatch.Groups[1].Value.ToUpperInvariant() : string.Empty;

        string serial = explicitSerial?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(serial) && !string.IsNullOrWhiteSpace(id))
        {
            var segments = id.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            if (segments.Length >= 3)
            {
                // Strip trailing "&0" suffix sometimes appended to USBSTOR serials
                var candidate = segments[2];
                var ampIdx = candidate.IndexOf('&');
                // Windows port-derived instance IDs look like "6&1a2b3c4d&0&2" (contains multiple '&' or starts with a single digit followed by '&')
                if (ampIdx > 0 && IsLikelyPortGeneratedInstance(candidate))
                {
                    serial = string.Empty;
                }
                else
                {
                    serial = ampIdx > 0 ? candidate[..ampIdx] : candidate;
                }
            }
        }

        serial = CleanSerial(serial);
        bool stable = !string.IsNullOrEmpty(vid)
                      && !string.IsNullOrEmpty(pid)
                      && IsSerialStable(serial);

        return (vid, pid, serial, stable);
    }

    public static bool IsLikelyPortGeneratedInstance(string segment)
    {
        if (string.IsNullOrWhiteSpace(segment))
            return true;

        var parts = segment.Split('&');
        // Example: 6&23A1B4C&0&3 or 7&1F4A&0
        if (parts.Length >= 3)
            return true;
        if (parts.Length == 2 && parts[0].Length <= 2)
            return true;

        return false;
    }

    public static bool IsSerialStable(string? serial)
    {
        if (string.IsNullOrWhiteSpace(serial))
            return false;

        var s = serial.Trim();
        if (s.Length < 4)
            return false;

        if (s.Contains('&'))
            return false;

        // Reject trivial placeholder serials like 00000000 or FFFFFFFF or 12345678
        bool allSame = true;
        for (int i = 1; i < s.Length; i++)
        {
            if (char.ToUpperInvariant(s[i]) != char.ToUpperInvariant(s[0]))
            {
                allSame = false;
                break;
            }
        }
        if (allSame)
            return false;

        if (string.Equals(s, "0123456789", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(s, "12345678", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(s, "UNKNOWN", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(s, "NONE", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return true;
    }

    private static string CleanSerial(string serial)
    {
        if (string.IsNullOrWhiteSpace(serial))
            return string.Empty;

        var sb = new StringBuilder(serial.Length);
        foreach (char c in serial.Trim())
        {
            if (char.IsLetterOrDigit(c) || c == '-' || c == '_')
            {
                sb.Append(char.ToUpperInvariant(c));
            }
        }
        return sb.ToString();
    }

    public static string ComputeDeviceHash(string vid, string pid, string serial, string pnpInstanceId, out bool hasStableIdentity)
    {
        var normVid = (vid ?? string.Empty).Trim().ToUpperInvariant();
        var normPid = (pid ?? string.Empty).Trim().ToUpperInvariant();
        var normSerial = CleanSerial(serial ?? string.Empty);

        hasStableIdentity = !string.IsNullOrEmpty(normVid) && !string.IsNullOrEmpty(normPid) && IsSerialStable(normSerial);

        if (hasStableIdentity)
        {
            var canonical = $"VID={normVid}|PID={normPid}|SERIAL={normSerial}";
            return Sha256Hex(canonical);
        }

        // Unstable device: hash from PnP instance so it is tracked within the session only
        var fallbackCanonical = $"UNSTABLE|VID={normVid}|PID={normPid}|PNP={(pnpInstanceId ?? string.Empty).Trim().ToUpperInvariant()}";
        return "UNSTABLE-" + Sha256Hex(fallbackCanonical)[..24];
    }

    public static void PopulateIdentity(UsbDeviceInfo device)
    {
        var parsed = ParsePnpInstanceId(device.PnpInstanceId, device.SerialNumber);
        if (string.IsNullOrWhiteSpace(device.Vid))
            device.Vid = parsed.Vid;
        if (string.IsNullOrWhiteSpace(device.Pid))
            device.Pid = parsed.Pid;
        if (string.IsNullOrWhiteSpace(device.SerialNumber))
            device.SerialNumber = parsed.Serial;

        device.DeviceHash = ComputeDeviceHash(device.Vid, device.Pid, device.SerialNumber, device.PnpInstanceId, out bool stable);
        device.HasStableIdentity = stable;

        // Classify composite if children include more than one functional interface (e.g. Storage + HID)
        if (!device.IsComposite && device.Children.Count > 1)
        {
            bool hasHid = device.IsHid;
            bool hasStorage = device.IsStorage;
            foreach (var child in device.Children)
            {
                if (child.IsHid) hasHid = true;
                if (child.IsStorage) hasStorage = true;
            }
            if ((hasHid && hasStorage) || device.PnpInstanceId.Contains("MI_", StringComparison.OrdinalIgnoreCase))
            {
                device.IsComposite = true;
            }
        }
    }

    public static string ExtractHardwareId(UsbDeviceInfo device)
    {
        if (!string.IsNullOrWhiteSpace(device.Vid) && !string.IsNullOrWhiteSpace(device.Pid))
            return $"USB\\VID_{device.Vid}&PID_{device.Pid}";
        return device.PnpInstanceId;
    }

    public static string Sha256Hex(string input)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(input));
        return Convert.ToHexString(bytes);
    }

    public static string Sha256FileHex(string filePath)
    {
        using var stream = File.OpenRead(filePath);
        var bytes = SHA256.HashData(stream);
        return Convert.ToHexString(bytes);
    }
}
