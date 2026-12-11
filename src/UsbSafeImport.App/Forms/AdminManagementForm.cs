using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;
using UsbSafeImport.App.Services;
using UsbSafeImport.Contracts;
using UsbSafeImport.Core.Audit;
using UsbSafeImport.Core.Auth;
using UsbSafeImport.Core.Devices;
using UsbSafeImport.Core.Policy;

namespace UsbSafeImport.App.Forms;

public sealed class AdminManagementForm : Form
{
    private readonly EndpointController _controller;
    private readonly TwoStepProof _authProof;

    // Tab 1: Devices & HID/Composite Tree
    private DataGridView _dgvDevices = null!;
    private TreeView _tvHardwareTree = null!;
    private List<(UsbDeviceInfo Device, PolicyEvaluationResult Eval)> _currentDevices = new();

    // Tab 2: Baseline & Windows Group Policy
    private DataGridView _dgvBaseline = null!;
    private CheckBox _chkDefaultDeny = null!;
    private CheckBox _chkStrictComposite = null!;
    private CheckBox _chkReadOnly = null!;
    private CheckBox _chkDisableAutoRun = null!;
    private CheckBox _chkRestrictExplorer = null!;
    private TextBox _txtExplorerDrive = null!;
    private TextBox _txtWindowsVerifyLog = null!;

    // Tab 3: Audit SQLite, Hash Chain & PDF Report
    private DataGridView _dgvSessions = null!;
    private DataGridView _dgvAuditChain = null!;
    private Label _lblIntegrityResult = null!;

    // Tab 4: SOC Central & Network Quarantine
    private TextBox _txtServerUrl = null!;
    private TextBox _txtEndpointId = null!;
    private CheckBox _chkAutoQuarantine = null!;
    private CheckBox _chkRealFirewall = null!;
    private Label _lblQuarantineStatus = null!;

    // Tab 5: Scan Engines & Auth
    private CheckBox _chkDefender = null!;
    private CheckBox _chkVirusTotal = null!;
    private TextBox _txtVtApiKey = null!;
    private TextBox _txtNewPassword = null!;

    public AdminManagementForm(EndpointController controller, TwoStepProof authProof)
    {
        _controller = controller;
        _authProof = authProof;

        Text = "Quản lý USB, Chính sách Windows, Nhật ký & Hệ thống Admin SOC";
        Size = new Size(1160, 740);
        StartPosition = FormStartPosition.CenterParent;
        Font = new Font("Segoe UI", 9.2f);
        BackColor = Color.FromArgb(248, 250, 252);

        var header = new Panel { Dock = DockStyle.Top, Height = 54, BackColor = Color.FromArgb(15, 35, 66) };
        header.Controls.Add(new Label
        {
            Text = $"QUẢN LÝ USB VÀ LỊCH SỬ  •  Phê duyệt bởi: {authProof.ApproverIdentity}  (Hello: {authProof.WindowsHelloStatus})",
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
            AutoSize = true,
            Location = new Point(16, 16)
        });

        var tabs = new TabControl { Dock = DockStyle.Fill, Padding = new Point(12, 6) };
        tabs.TabPages.Add(BuildDevicesTab());
        tabs.TabPages.Add(BuildBaselineAndPolicyTab());
        tabs.TabPages.Add(BuildAuditTab());
        tabs.TabPages.Add(BuildSocQuarantineTab());
        tabs.TabPages.Add(BuildEnginesAndAuthTab());

        Controls.Add(tabs);
        Controls.Add(header);

        Load += async (_, _) => await RefreshAllTabsAsync();
    }

    private TabPage BuildDevicesTab()
    {
        var tab = new TabPage("1. Thiết bị USB & Cây HID/Tổng hợp") { Padding = new Padding(10) };
        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, SplitterDistance = 300 };

        var topPanel = new Panel { Dock = DockStyle.Fill };
        var toolbar = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 40, FlowDirection = FlowDirection.LeftToRight };
        toolbar.Controls.Add(MakeBtn("Allow + Ghi nhớ", Color.FromArgb(22, 163, 74), async () => await UpdateSelectedDevicePolicyAsync(DevicePolicyAction.Allow, DeviceTrustState.Remembered)));
        toolbar.Controls.Add(MakeBtn("Allow (Nhập 1 lần)", Color.FromArgb(37, 99, 235), () => GrantOneTimeForSelected()));
        toolbar.Controls.Add(MakeBtn("Block (Trong app)", Color.FromArgb(217, 119, 6), async () => await UpdateSelectedDevicePolicyAsync(DevicePolicyAction.Block, DeviceTrustState.Unknown)));
        toolbar.Controls.Add(MakeBtn("Reject (Cấp Windows)", Color.FromArgb(220, 38, 38), async () => await UpdateSelectedDevicePolicyAsync(DevicePolicyAction.Reject, DeviceTrustState.Unknown)));
        toolbar.Controls.Add(MakeBtn("Bỏ ghi nhớ", Color.SlateGray, () => ForgetSelectedDevice()));
        toolbar.Controls.Add(MakeBtn("Vô hiệu hóa PnP", Color.DarkRed, async () => await ToggleSelectedPnpAsync(enable: false)));
        toolbar.Controls.Add(MakeBtn("Bật lại PnP", Color.Teal, async () => await ToggleSelectedPnpAsync(enable: true)));
        toolbar.Controls.Add(MakeBtn("↻ Làm mới", Color.FromArgb(51, 65, 85), async () => await RefreshAllTabsAsync()));

        _dgvDevices = new DataGridView
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = Color.White
        };
        _dgvDevices.Columns.Add("Name", "Thiết bị USB");
        _dgvDevices.Columns.Add("VidPid", "VID / PID / Serial");
        _dgvDevices.Columns.Add("Stable", "Định danh");
        _dgvDevices.Columns.Add("Composite", "Composite/HID");
        _dgvDevices.Columns.Add("Trust", "Tin cậy");
        _dgvDevices.Columns.Add("Action", "Quyết định App");
        _dgvDevices.Columns.Add("WinVerified", "Xác nhận Windows");

        topPanel.Controls.Add(_dgvDevices);
        topPanel.Controls.Add(toolbar);
        split.Panel1.Controls.Add(topPanel);

        var bottomGrp = new GroupBox { Text = "Cây thiết bị USB / HID & Giao diện con (Kiểm soát Composite / BadUSB)", Dock = DockStyle.Fill };
        _tvHardwareTree = new TreeView { Dock = DockStyle.Fill, Font = new Font("Consolas", 9f) };
        bottomGrp.Controls.Add(_tvHardwareTree);
        split.Panel2.Controls.Add(bottomGrp);

        tab.Controls.Add(split);
        return tab;
    }

    private TabPage BuildBaselineAndPolicyTab()
    {
        var tab = new TabPage("2. Baseline chống tự khóa & Group Policy") { Padding = new Padding(10) };
        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Vertical, SplitterDistance = 560 };

        // Left: Baseline anti-lockout grid
        var leftPanel = new Panel { Dock = DockStyle.Fill };
        var lblBase = new Label
        {
            Text = "Danh sách Baseline thiết yếu (Hub, Bộ điều khiển USB, Bàn phím, Chuột) — Bảo vệ chống tự khóa trước khi bật DenyUnspecified:",
            Dock = DockStyle.Top,
            Height = 36,
            Font = new Font("Segoe UI", 9f, FontStyle.Bold)
        };
        var baseBar = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 38 };
        baseBar.Controls.Add(MakeBtn("🔍 Quét lại & Duyệt Baseline hiện tại", Color.FromArgb(37, 99, 235), () => RefreshBaselineFromHardware()));
        baseBar.Controls.Add(MakeBtn("✔ Kiểm tra an toàn chống tự khóa", Color.Teal, () => CheckBaselineSafety()));

        _dgvBaseline = new DataGridView
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = Color.White
        };
        _dgvBaseline.Columns.Add("Cat", "Nhóm thiết yếu");
        _dgvBaseline.Columns.Add("Name", "Tên thiết bị");
        _dgvBaseline.Columns.Add("Pnp", "PnP Instance ID");

        leftPanel.Controls.Add(_dgvBaseline);
        leftPanel.Controls.Add(baseBar);
        leftPanel.Controls.Add(lblBase);
        split.Panel1.Controls.Add(leftPanel);

        // Right: Windows Policies + Preview + Apply + Rollback
        var rightPanel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(8, 0, 0, 0) };
        var grpPol = new GroupBox { Text = "Chính sách cấp Windows (có hiệu lực ngay cả khi App đã đóng)", Dock = DockStyle.Top, Height = 235 };

        _chkDefaultDeny = new CheckBox { Text = "Mặc định từ chối USB chưa duyệt (Group Policy DenyUnspecified = 1)", Location = new Point(14, 26), Size = new Size(490, 24) };
        _chkStrictComposite = new CheckBox { Text = "Từ chối nghiêm ngặt thiết bị tổng hợp (Composite Storage + HID) chưa duyệt", Location = new Point(14, 54), Size = new Size(490, 24) };
        _chkReadOnly = new CheckBox { Text = "Bật chế độ CHỈ ĐỌC USB (StorageDevicePolicies\\WriteProtect = 1)", Location = new Point(14, 82), Size = new Size(490, 24) };
        _chkDisableAutoRun = new CheckBox { Text = "Tắt AutoRun trên mọi ổ đĩa (Explorer\\NoDriveTypeAutoRun = 0xFF)", Location = new Point(14, 110), Size = new Size(490, 24) };
        _chkRestrictExplorer = new CheckBox { Text = "Thử chế độ hạn chế đọc USB qua Explorer (NTFS ACL / Service Identity):", Location = new Point(14, 138), Size = new Size(490, 24) };
        _txtExplorerDrive = new TextBox { Location = new Point(36, 166), Size = new Size(140, 26), PlaceholderText = @"VD: E:\" };

        var btnBar = new FlowLayoutPanel { Location = new Point(12, 196), Size = new Size(510, 36) };
        btnBar.Controls.Add(MakeBtn("Xem trước (Diff)", Color.SlateGray, () => ShowPolicyPreview()));
        btnBar.Controls.Add(MakeBtn("Áp Group Policy & Storage (Helper)", Color.FromArgb(22, 163, 74), async () => await ApplyWindowsPoliciesAsync()));
        btnBar.Controls.Add(MakeBtn("⏪ Hoàn tác (Rollback)", Color.FromArgb(220, 38, 38), async () => await RollbackPolicyAsync()));

        grpPol.Controls.AddRange(new Control[] { _chkDefaultDeny, _chkStrictComposite, _chkReadOnly, _chkDisableAutoRun, _chkRestrictExplorer, _txtExplorerDrive, btnBar });

        var grpVerify = new GroupBox { Text = "Trạng thái xác nhận thực tế từ hệ điều hành Windows (Registry / PnP / Firewall)", Dock = DockStyle.Fill };
        var btnVerifyNow = MakeBtn("✔ Đọc & Xác nhận lại trạng thái Windows thực tế", Color.FromArgb(37, 99, 235), async () => await VerifyWindowsNowAsync());
        btnVerifyNow.Dock = DockStyle.Top;
        _txtWindowsVerifyLog = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Font = new Font("Consolas", 9f), BackColor = Color.FromArgb(15, 23, 42), ForeColor = Color.FromArgb(226, 232, 240) };
        grpVerify.Controls.Add(_txtWindowsVerifyLog);
        grpVerify.Controls.Add(btnVerifyNow);

        rightPanel.Controls.Add(grpVerify);
        rightPanel.Controls.Add(grpPol);
        split.Panel2.Controls.Add(rightPanel);

        tab.Controls.Add(split);
        return tab;
    }

    private TabPage BuildAuditTab()
    {
        var tab = new TabPage("3. Nhật ký SQLite, Chuỗi băm & Báo cáo PDF") { Padding = new Padding(10) };
        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, SplitterDistance = 260 };

        var topPanel = new Panel { Dock = DockStyle.Fill };
        var topBar = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 38 };
        topBar.Controls.Add(MakeBtn("📄 Xuất báo cáo PDF phiên đang chọn", Color.FromArgb(37, 99, 235), () => ExportSelectedSessionPdf()));
        topBar.Controls.Add(MakeBtn("🛡 Kiểm tra toàn vẹn chuỗi băm & Checkpoint ngoài DB", Color.FromArgb(22, 163, 74), () => VerifyAuditHashChain()));
        topBar.Controls.Add(MakeBtn("🗑 Xóa sạch lịch sử & Reset chuỗi băm", Color.FromArgb(220, 38, 38), async () => await ResetAuditHistoryAsync()));
        _lblIntegrityResult = new Label { AutoSize = true, Padding = new Padding(8, 8, 0, 0), Font = new Font("Segoe UI", 9f, FontStyle.Bold) };
        topBar.Controls.Add(_lblIntegrityResult);

        _dgvSessions = new DataGridView
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = Color.White
        };
        _dgvSessions.Columns.Add("SessionId", "Mã phiên");
        _dgvSessions.Columns.Add("Time", "Thời điểm (UTC)");
        _dgvSessions.Columns.Add("Device", "Thiết bị USB");
        _dgvSessions.Columns.Add("Decision", "Quyết định");
        _dgvSessions.Columns.Add("Files", "Số tệp");
        _dgvSessions.Columns.Add("Wsb", "Mở WSB");

        topPanel.Controls.Add(_dgvSessions);
        topPanel.Controls.Add(topBar);
        split.Panel1.Controls.Add(topPanel);

        var bottomGrp = new GroupBox { Text = "Chuỗi nhật ký kiểm toán nối băm SHA-256 (Tamper-Evident Audit Chain)", Dock = DockStyle.Fill };
        _dgvAuditChain = new DataGridView
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = Color.White
        };
        _dgvAuditChain.Columns.Add("Seq", "#");
        _dgvAuditChain.Columns.Add("Time", "UTC");
        _dgvAuditChain.Columns.Add("Event", "Sự kiện");
        _dgvAuditChain.Columns.Add("Actor", "Chủ thể");
        _dgvAuditChain.Columns.Add("Hash", "EntryHash (SHA-256)");
        _dgvAuditChain.Columns.Add("Payload", "Chi tiết");

        bottomGrp.Controls.Add(_dgvAuditChain);
        split.Panel2.Controls.Add(bottomGrp);

        tab.Controls.Add(split);
        return tab;
    }

    private TabPage BuildSocQuarantineTab()
    {
        var tab = new TabPage("4. Hệ thống Admin SOC & Tạm chặn kết nối") { Padding = new Padding(16) };

        var grpSoc = new GroupBox { Text = "Kết nối Trung tâm Quản trị SOC & Phản ứng sự cố USB lạ", Location = new Point(16, 16), Size = new Size(1080, 260) };
        grpSoc.Controls.Add(new Label { Text = "Địa chỉ máy chủ Admin SOC:", Location = new Point(18, 34), AutoSize = true });
        _txtServerUrl = new TextBox { Location = new Point(220, 30), Size = new Size(340, 26) };

        grpSoc.Controls.Add(new Label { Text = "Định danh máy nội bộ (EndpointId):", Location = new Point(18, 70), AutoSize = true });
        _txtEndpointId = new TextBox { Location = new Point(220, 66), Size = new Size(340, 26) };

        _chkAutoQuarantine = new CheckBox
        {
            Text = "Tự động gửi cảnh báo về Admin SOC VÀ tạm thời chặn kết nối mạng khi phát hiện cắm USB lạ",
            Location = new Point(18, 108),
            Size = new Size(800, 26),
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold)
        };
        _chkRealFirewall = new CheckBox
        {
            Text = "Dùng Windows Defender Firewall thực tế (chặn toàn bộ mạng trừ Admin SOC — yêu cầu quyền Administrator; tắt để chạy chế độ mô phỏng an toàn)",
            Location = new Point(18, 140),
            Size = new Size(960, 26)
        };

        var btnSaveSoc = MakeBtn("💾 Lưu cấu hình SOC", Color.FromArgb(37, 99, 235), () => SaveSocConfig());
        btnSaveSoc.Location = new Point(18, 184);

        var btnOpenDashboard = MakeBtn("🌐 Mở bảng điều khiển Admin SOC (Trình duyệt)", Color.FromArgb(15, 118, 110), () =>
        {
            try { Process.Start(new ProcessStartInfo(_txtServerUrl.Text.Trim()) { UseShellExecute = true }); }
            catch (Exception ex) { MessageBox.Show($"Không mở được trình duyệt: {ex.Message}"); }
        });
        btnOpenDashboard.Location = new Point(190, 184);

        grpSoc.Controls.AddRange(new Control[] { _txtServerUrl, _txtEndpointId, _chkAutoQuarantine, _chkRealFirewall, btnSaveSoc, btnOpenDashboard });

        var grpQ = new GroupBox { Text = "Trạng thái Cách ly Mạng (Network Quarantine) hiện tại của máy", Location = new Point(16, 294), Size = new Size(1080, 170) };
        _lblQuarantineStatus = new Label { Location = new Point(18, 34), Size = new Size(1030, 50), Font = new Font("Segoe UI", 10.5f, FontStyle.Bold) };

        var btnForceQ = MakeBtn("🔒 Kích hoạt tạm chặn kết nối ngay (Test)", Color.FromArgb(220, 38, 38), async () =>
        {
            await _controller.ApplyLocalQuarantineAsync("Quản trị viên kích hoạt kiểm thử tạm chặn kết nối mạng.", requestElevation: _chkRealFirewall.Checked);
            RefreshQuarantineLabel();
        });
        btnForceQ.Location = new Point(18, 104);

        var btnReleaseQ = MakeBtn("🔓 Khôi phục / Gỡ chặn kết nối (Quản trị viên)", Color.FromArgb(22, 163, 74), async () =>
        {
            await _controller.ReleaseLocalQuarantineAsync("Quản trị viên gỡ tạm chặn kết nối tại máy trạm.", requestElevation: _controller.CurrentQuarantineState == QuarantineState.ActiveFirewall);
            RefreshQuarantineLabel();
        });
        btnReleaseQ.Location = new Point(310, 104);

        grpQ.Controls.AddRange(new Control[] { _lblQuarantineStatus, btnForceQ, btnReleaseQ });

        tab.Controls.AddRange(new Control[] { grpSoc, grpQ });
        return tab;
    }

    private TabPage BuildEnginesAndAuthTab()
    {
        var tab = new TabPage("5. Engine quét & Xác thực") { Padding = new Padding(16) };

        var grpEng = new GroupBox { Text = "Cấu hình Quét nhiều Engine (Local Static Rules luôn bắt buộc)", Location = new Point(16, 16), Size = new Size(1080, 180) };
        _chkDefender = new CheckBox { Text = "Bật Windows Defender (MpCmdRun.exe — engine bắt buộc, chặn tệp nếu báo lỗi hoặc timeout)", Location = new Point(18, 32), Size = new Size(760, 24) };
        _chkVirusTotal = new CheckBox { Text = "Bật tra cứu VirusTotal (Tùy chọn — CHỈ gửi mã băm SHA-256, không tải tệp lên mạng)", Location = new Point(18, 64), Size = new Size(760, 24) };
        grpEng.Controls.Add(new Label { Text = "VirusTotal API Key:", Location = new Point(18, 102), AutoSize = true });
        _txtVtApiKey = new TextBox { Location = new Point(160, 98), Size = new Size(440, 26), UseSystemPasswordChar = true };
        var btnSaveEng = MakeBtn("💾 Lưu cấu hình Engine", Color.FromArgb(37, 99, 235), () => SaveEngineConfig());
        btnSaveEng.Location = new Point(18, 134);
        grpEng.Controls.AddRange(new Control[] { _chkDefender, _chkVirusTotal, _txtVtApiKey, btnSaveEng });

        var grpAuth = new GroupBox { Text = "Bảo mật mật khẩu ứng dụng (PBKDF2-SHA256 có salt) & Windows Hello", Location = new Point(16, 214), Size = new Size(1080, 170) };
        grpAuth.Controls.Add(new Label { Text = "Mật khẩu ứng dụng mới (tối thiểu 6 ký tự):", Location = new Point(18, 36), AutoSize = true });
        _txtNewPassword = new TextBox { Location = new Point(290, 32), Size = new Size(260, 26), UseSystemPasswordChar = true };
        var btnChangePwd = MakeBtn("🔑 Đổi mật khẩu ứng dụng", Color.FromArgb(217, 119, 6), () => ChangeAppPassword());
        btnChangePwd.Location = new Point(566, 30);

        var btnTestHello = MakeBtn("🔐 Kiểm tra trạng thái Windows Hello trên máy này", Color.Teal, async () =>
        {
            var r = await _controller.WindowsHello.CheckAvailabilityAsync();
            MessageBox.Show($"Trạng thái: {r.StatusCode}\n{r.Message}", "Windows Hello API", MessageBoxButtons.OK, MessageBoxIcon.Information);
        });
        btnTestHello.Location = new Point(18, 86);
        grpAuth.Controls.AddRange(new Control[] { _txtNewPassword, btnChangePwd, btnTestHello });

        tab.Controls.AddRange(new Control[] { grpEng, grpAuth });
        return tab;
    }

    // --- Actions & Data Binding ---

    private async Task RefreshAllTabsAsync()
    {
        // Tab 1: Devices + Tree
        _currentDevices = _controller.ScanDevicesAndEvaluate(triggerAlertsForUnknown: false);
        _dgvDevices.Rows.Clear();
        foreach (var (dev, eval) in _currentDevices)
        {
            _dgvDevices.Rows.Add(
                dev.FriendlyName,
                dev.DisplayId,
                dev.HasStableIdentity ? "Ổn định (Hash)" : "Thiếu serial (1 phiên)",
                dev.IsComposite ? "⚠ Composite (Storage+HID)" : (dev.IsHid ? "HID" : "Mass Storage"),
                eval.TrustState.ToString(),
                eval.IntendedAction.ToString(),
                eval.WindowsVerifiedStatus.ToString());
        }

        _tvHardwareTree.Nodes.Clear();
        foreach (var root in _controller.DeviceDiscovery.BuildUsbAndHidTree())
        {
            _tvHardwareTree.Nodes.Add(ToTreeNode(root));
        }
        _tvHardwareTree.ExpandAll();

        // Tab 2: Baseline & Policy toggles
        var baseline = _controller.AuditStore.GetBaselineDevices();
        _dgvBaseline.Rows.Clear();
        foreach (var b in baseline)
            _dgvBaseline.Rows.Add(b.Category, b.FriendlyName, b.PnpInstanceId);

        _chkDefaultDeny.Checked = _controller.Config.DefaultDenyUnknownWindows;
        _chkStrictComposite.Checked = _controller.Config.StrictRejectUnapprovedComposite;
        _chkReadOnly.Checked = _controller.Config.EnforceUsbReadOnly;
        _chkDisableAutoRun.Checked = _controller.Config.DisableAutoRun;
        _chkRestrictExplorer.Checked = _controller.Config.RestrictExplorerWithServiceIdentity;

        await VerifyWindowsNowAsync();

        // Tab 3: Sessions & Audit Chain
        _dgvSessions.Rows.Clear();
        foreach (var s in _controller.AuditStore.GetRecentSessions())
        {
            _dgvSessions.Rows.Add(s.SessionId, s.StartedUtc.ToString("yyyy-MM-dd HH:mm:ss"), s.DeviceName, s.PolicyDecision, s.Files.Count, s.SandboxLaunched ? "Đã mở WSB" : "Chưa mở");
        }

        _dgvAuditChain.Rows.Clear();
        foreach (var a in _controller.AuditStore.GetAuditEntries(100))
        {
            _dgvAuditChain.Rows.Add(a.SeqNo, a.TimestampUtc.ToString("HH:mm:ss"), a.EventType, a.Actor, a.EntryHash[..16] + "...", a.PayloadJson);
        }

        // Tab 4: SOC & Quarantine
        _txtServerUrl.Text = _controller.Config.AdminServerUrl;
        _txtEndpointId.Text = _controller.Config.EndpointId;
        _chkAutoQuarantine.Checked = _controller.Config.AutoQuarantineOnUnknownUsb;
        _chkRealFirewall.Checked = _controller.Config.UseRealFirewallQuarantine;
        RefreshQuarantineLabel();

        // Tab 5: Engines
        _chkDefender.Checked = _controller.Config.EnableDefender;
        _chkVirusTotal.Checked = _controller.Config.EnableVirusTotal;
        _txtVtApiKey.Text = _controller.Config.VirusTotalApiKey;
    }

    private static TreeNode ToTreeNode(UsbDeviceNode n)
    {
        var label = $"{n.FriendlyName} [{n.DeviceClass}] ({n.PnpInstanceId})";
        var tn = new TreeNode(label);
        if (n.IsHid) tn.ForeColor = Color.DarkOrange;
        else if (n.IsStorage) tn.ForeColor = Color.DarkBlue;
        foreach (var child in n.Children)
            tn.Nodes.Add(ToTreeNode(child));
        return tn;
    }

    private (UsbDeviceInfo Device, PolicyEvaluationResult Eval)? GetSelectedDevice()
    {
        if (_dgvDevices.SelectedRows.Count == 0) return null;
        int idx = _dgvDevices.SelectedRows[0].Index;
        if (idx < 0 || idx >= _currentDevices.Count) return null;
        return _currentDevices[idx];
    }

    private async Task UpdateSelectedDevicePolicyAsync(DevicePolicyAction action, DeviceTrustState trust)
    {
        var sel = GetSelectedDevice();
        if (sel == null) { MessageBox.Show("Chọn một thiết bị USB trong danh sách."); return; }

        var dev = sel.Value.Device;
        if (trust == DeviceTrustState.Remembered && !dev.HasStableIdentity)
        {
            MessageBox.Show("Thiết bị này thiếu định danh ổn định (VID/PID/Serial hợp lệ) nên KHÔNG thể ghi nhớ vĩnh viễn. Hãy dùng 'Allow (Nhập 1 lần)' cho từng phiên!", "Không thể ghi nhớ", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        var rec = new DevicePolicyRecord
        {
            DeviceHash = dev.DeviceHash,
            PnpInstanceId = dev.PnpInstanceId,
            FriendlyName = dev.FriendlyName,
            Vid = dev.Vid,
            Pid = dev.Pid,
            SerialHint = dev.SerialNumber,
            HasStableIdentity = dev.HasStableIdentity,
            TrustState = trust,
            IntendedAction = action,
            WindowsVerifiedStatus = action == DevicePolicyAction.Reject ? PolicyApplyStatus.Pending : PolicyApplyStatus.NotApplied,
            UpdatedUtc = DateTime.UtcNow,
            UpdatedBy = _authProof.ApproverIdentity
        };

        _controller.AuditStore.UpsertDevicePolicy(rec);
        _controller.AuditStore.AppendAuditEvent("DEVICE_POLICY_CHANGED", _authProof.ApproverIdentity, dev.DeviceHash, new { action, trust, dev.FriendlyName });
        await RefreshAllTabsAsync();
    }

    private void GrantOneTimeForSelected()
    {
        var sel = GetSelectedDevice();
        if (sel == null) return;
        _controller.PolicyEngine.GrantSessionApproval(sel.Value.Device.DeviceHash);
        _controller.AuditStore.AppendAuditEvent("DEVICE_APPROVED_ONCE", _authProof.ApproverIdentity, sel.Value.Device.DeviceHash, new { sel.Value.Device.FriendlyName });
        _ = RefreshAllTabsAsync();
    }

    private void ForgetSelectedDevice()
    {
        var sel = GetSelectedDevice();
        if (sel == null) return;
        _controller.AuditStore.DeleteDevicePolicy(sel.Value.Device.DeviceHash);
        _controller.PolicyEngine.RevokeSessionApproval(sel.Value.Device.DeviceHash);
        _controller.AuditStore.AppendAuditEvent("DEVICE_FORGOTTEN", _authProof.ApproverIdentity, sel.Value.Device.DeviceHash, new { sel.Value.Device.FriendlyName });
        _ = RefreshAllTabsAsync();
    }

    private async Task ToggleSelectedPnpAsync(bool enable)
    {
        var sel = GetSelectedDevice();
        if (sel == null) return;
        var dev = sel.Value.Device;
        var resp = await _controller.HelperClient.SendAsync(new HelperRequest
        {
            Operation = HelperOperation.TogglePnpDevice,
            TargetPnpInstanceId = dev.PnpInstanceId,
            EnableDevice = enable,
            DryRun = dev.IsSimulated,
            DevicePolicy = new DevicePolicyHelperPayload { ApprovedBaseline = _controller.AuditStore.GetBaselineDevices() }
        }, requestElevationIfNeeded: !dev.IsSimulated && !AppPasswordService.IsCurrentProcessAdministrator());

        _controller.AuditStore.AppendAuditEvent("HELPER_TOGGLE_PNP", _authProof.ApproverIdentity, dev.DeviceHash, new { enable, resp.Success, resp.Message });
        MessageBox.Show(resp.Message, "Kết quả Admin Helper (PnP)", MessageBoxButtons.OK, resp.Success ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        await RefreshAllTabsAsync();
    }

    private void RefreshBaselineFromHardware()
    {
        var list = _controller.DeviceDiscovery.DiscoverEssentialBaselineDevices(_authProof.ApproverIdentity);
        _controller.AuditStore.SaveBaselineDevices(list);
        _controller.AuditStore.AppendAuditEvent("BASELINE_APPROVED", _authProof.ApproverIdentity, "", new { count = list.Count });
        MessageBox.Show($"Đã quét và lưu {list.Count} thiết bị thiết yếu (Hub, Host Controller, Bàn phím, Chuột) vào Baseline chống tự khóa.", "Baseline", MessageBoxButtons.OK, MessageBoxIcon.Information);
        _ = RefreshAllTabsAsync();
    }

    private void CheckBaselineSafety()
    {
        var res = _controller.PolicyEngine.ValidateBaselineBeforeDefaultDeny(_controller.AuditStore.GetBaselineDevices());
        MessageBox.Show(res.Message, "Kiểm tra Baseline chống tự khóa", MessageBoxButtons.OK, res.IsSafeForDefaultDeny ? MessageBoxIcon.Information : MessageBoxIcon.Error);
    }

    private void ShowPolicyPreview()
    {
        SyncPolicyCheckboxesToConfig();
        var payload = _controller.PolicyEngine.BuildWindowsPolicyPayload(
            _controller.AuditStore.GetAllDevicePolicies().Values,
            _controller.AuditStore.GetBaselineDevices(),
            _controller.Config);
        MessageBox.Show(_controller.PolicyEngine.BuildPolicyPreviewSummary(payload, _controller.Config), "Xem trước chính sách Windows", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private async Task ApplyWindowsPoliciesAsync()
    {
        SyncPolicyCheckboxesToConfig();
        var policies = _controller.AuditStore.GetAllDevicePolicies().Values;
        var baseline = _controller.AuditStore.GetBaselineDevices();

        if (_controller.Config.DefaultDenyUnknownWindows)
        {
            var check = _controller.PolicyEngine.ValidateBaselineBeforeDefaultDeny(baseline);
            if (!check.IsSafeForDefaultDeny)
            {
                MessageBox.Show(check.Message, "Chặn chống tự khóa", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
        }

        var payload = _controller.PolicyEngine.BuildWindowsPolicyPayload(policies, baseline, _controller.Config);
        bool needUac = !AppPasswordService.IsCurrentProcessAdministrator();

        var r1 = await _controller.HelperClient.SendAsync(new HelperRequest
        {
            Operation = HelperOperation.ApplyDevicePolicy,
            DevicePolicy = payload,
            BackupDirectory = _controller.PolicyBackupsDir
        }, requestElevationIfNeeded: needUac);

        if (!string.IsNullOrWhiteSpace(r1.SnapshotPath))
            _controller.AuditStore.SaveSetting("LastPolicySnapshotPath", r1.SnapshotPath);

        var r2 = await _controller.HelperClient.SendAsync(new HelperRequest
        {
            Operation = HelperOperation.ApplyStoragePolicies,
            StoragePolicy = new StoragePolicyHelperPayload
            {
                EnforceUsbReadOnly = _controller.Config.EnforceUsbReadOnly,
                DisableAutoRun = _controller.Config.DisableAutoRun
            },
            BackupDirectory = _controller.PolicyBackupsDir
        }, requestElevationIfNeeded: needUac);

        string summary = $"[Group Policy thiết bị] {r1.Status}: {r1.Message}\n\n[Chỉ đọc USB & AutoRun] {r2.Status}: {r2.Message}";

        if (_controller.Config.RestrictExplorerWithServiceIdentity)
        {
            var r3 = await _controller.HelperClient.SendAsync(new HelperRequest
            {
                Operation = HelperOperation.ApplyExplorerRestriction,
                ExplorerPolicy = new ExplorerRestrictionHelperPayload
                {
                    RestrictStandardUserExplorer = true,
                    TargetDriveRoot = _txtExplorerDrive.Text.Trim()
                }
            }, requestElevationIfNeeded: needUac);
            summary += $"\n\n[Hạn chế Explorer] {r3.Status}: {r3.Message}";
        }

        _controller.AuditStore.AppendAuditEvent("WINDOWS_POLICY_APPLIED", _authProof.ApproverIdentity, "", new { devicePolicySuccess = r1.Success, r1.SnapshotPath, storagePolicySuccess = r2.Success });
        MessageBox.Show(summary, "Kết quả áp dụng chính sách Windows", MessageBoxButtons.OK, r1.Success ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        await VerifyWindowsNowAsync();
    }

    private async Task RollbackPolicyAsync()
    {
        var snapPath = _controller.AuditStore.GetSetting("LastPolicySnapshotPath", () => string.Empty);
        if (string.IsNullOrWhiteSpace(snapPath) || !File.Exists(snapPath))
        {
            using var ofd = new OpenFileDialog
            {
                InitialDirectory = _controller.PolicyBackupsDir,
                Filter = "Policy Snapshot (*.json)|*.json",
                Title = "Chọn tệp sao lưu chính sách để hoàn tác"
            };
            if (ofd.ShowDialog() != DialogResult.OK) return;
            snapPath = ofd.FileName;
        }

        var resp = await _controller.HelperClient.SendAsync(new HelperRequest
        {
            Operation = HelperOperation.RollbackPolicy,
            RollbackSnapshotPath = snapPath
        }, requestElevationIfNeeded: !AppPasswordService.IsCurrentProcessAdministrator());

        _controller.AuditStore.AppendAuditEvent("WINDOWS_POLICY_ROLLBACK", _authProof.ApproverIdentity, "", new { snapPath, resp.Success, resp.Message });
        MessageBox.Show(resp.Message, "Hoàn tác chính sách Windows", MessageBoxButtons.OK, resp.Success ? MessageBoxIcon.Information : MessageBoxIcon.Error);
        await VerifyWindowsNowAsync();
    }

    private async Task VerifyWindowsNowAsync()
    {
        await _controller.RefreshWindowsVerifiedStateAsync();
        var s = _controller.LastVerifiedWindowsState;
        if (s == null)
        {
            _txtWindowsVerifyLog.Text = "Chưa đọc được trạng thái từ Admin Helper.";
            return;
        }

        _txtWindowsVerifyLog.Text =
            $"Thời điểm xác minh (UTC): {s.VerifiedUtc:yyyy-MM-dd HH:mm:ss}\r\n" +
            $"Helper đang chạy quyền Administrator: {(s.IsElevated ? "CÓ" : "KHÔNG (cần UAC khi ghi HKLM)")}\r\n" +
            $"Group Policy DenyUnspecified (Chặn mặc định USB lạ khi app đóng): {(s.DenyUnspecifiedEnabled ? "BẬT (1)" : "TẮT (0)")}\r\n" +
            $"Group Policy DenyDeviceIDsRetroactive: {(s.DenyDeviceIdsRetroactive ? "BẬT (1)" : "TẮT (0)")}\r\n" +
            $"AllowDeviceIDs đang áp dụng trong HKLM: {s.AllowDeviceIds.Count} mục\r\n" +
            $"DenyDeviceIDs đang áp dụng trong HKLM: {s.DenyDeviceIds.Count} mục\r\n" +
            $"USB Chỉ đọc (StorageDevicePolicies\\WriteProtect): {(s.UsbWriteProtectEnabled ? "BẬT (Chỉ đọc)" : "TẮT")}\r\n" +
            $"Tắt AutoRun (Explorer\\NoDriveTypeAutoRun = 0xFF): {(s.AutoRunDisabled ? "BẬT" : "TẮT")}\r\n" +
            $"Defender for Endpoint Device Control: {s.DefenderDeviceControlStatus}\r\n" +
            $"Cách ly mạng Firewall thực tế: {(s.QuarantineFirewallActive ? "ĐANG CHẶN" : "Không")}  |  Cách ly mô phỏng: {(s.QuarantineSimulatedActive ? "ĐANG CHẶN" : "Không")}";
    }

    private void SyncPolicyCheckboxesToConfig()
    {
        var cfg = _controller.Config;
        cfg.DefaultDenyUnknownWindows = _chkDefaultDeny.Checked;
        cfg.StrictRejectUnapprovedComposite = _chkStrictComposite.Checked;
        cfg.EnforceUsbReadOnly = _chkReadOnly.Checked;
        cfg.DisableAutoRun = _chkDisableAutoRun.Checked;
        cfg.RestrictExplorerWithServiceIdentity = _chkRestrictExplorer.Checked;
        _controller.SaveConfig(cfg);
    }

    private void ExportSelectedSessionPdf()
    {
        var sessions = _controller.AuditStore.GetRecentSessions();
        if (sessions.Count == 0)
        {
            MessageBox.Show("Chưa có phiên nhập tệp nào trong lịch sử SQLite.", "Xuất PDF", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        int idx = _dgvSessions.SelectedRows.Count > 0 ? _dgvSessions.SelectedRows[0].Index : 0;
        var session = sessions[Math.Clamp(idx, 0, sessions.Count - 1)];

        using var sfd = new SaveFileDialog
        {
            FileName = $"BaoCao_{session.SessionId}.pdf",
            Filter = "PDF Report (*.pdf)|*.pdf"
        };
        if (sfd.ShowDialog() != DialogResult.OK) return;

        var integrity = _controller.AuditStore.VerifyAuditIntegrity();
        SessionPdfReportGenerator.GenerateSessionReportPdf(session, _controller.Config, integrity, sfd.FileName);
        _controller.AuditStore.AppendAuditEvent("PDF_REPORT_EXPORTED", _authProof.ApproverIdentity, session.DeviceHash, new { session.SessionId, sfd.FileName });
        MessageBox.Show($"Đã xuất báo cáo PDF thành công tại:\n{sfd.FileName}", "Xuất báo cáo PDF", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void VerifyAuditHashChain()
    {
        var report = _controller.AuditStore.VerifyAuditIntegrity();
        _lblIntegrityResult.Text = report.IsValid ? "✔ TOÀN VẸN HỢP LỆ" : "⚠ PHÁT HIỆN CAN THIỆP!";
        _lblIntegrityResult.ForeColor = report.IsValid ? Color.ForestGreen : Color.Firebrick;
        MessageBox.Show(report.Message, "Kiểm chứng chuỗi băm SHA-256 & Checkpoint ngoài DB", MessageBoxButtons.OK,
            report.IsValid ? MessageBoxIcon.Information : MessageBoxIcon.Error);
    }

    private async Task ResetAuditHistoryAsync()
    {
        var confirm = MessageBox.Show(
            "Xóa toàn bộ phiên nhập tệp, lịch sử chuỗi băm SQLite, tệp đầu ra tạm và danh sách USB đã ghi nhớ?\n(Giữ nguyên mật khẩu ứng dụng và Baseline chống tự khóa.)",
            "Xác nhận xóa lịch sử",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning);
        if (confirm != DialogResult.Yes) return;

        await _controller.ResetDemoDataAsync(clearRememberedDevices: true, alsoResetSocServer: false);
        await RefreshAllTabsAsync();
        MessageBox.Show("Đã xóa sạch lịch sử và khởi tạo lại chuỗi băm SHA-256 hợp lệ.", "Reset hoàn tất", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void SaveSocConfig()
    {
        var cfg = _controller.Config;
        cfg.AdminServerUrl = _txtServerUrl.Text.Trim();
        cfg.EndpointId = _txtEndpointId.Text.Trim();
        cfg.AutoQuarantineOnUnknownUsb = _chkAutoQuarantine.Checked;
        cfg.UseRealFirewallQuarantine = _chkRealFirewall.Checked;
        _controller.SaveConfig(cfg);
        MessageBox.Show("Đã lưu cấu hình kết nối Admin SOC & Cách ly mạng.", "Thành công", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void RefreshQuarantineLabel()
    {
        bool active = _controller.CurrentQuarantineState is QuarantineState.ActiveFirewall or QuarantineState.ActiveSimulated;
        _lblQuarantineStatus.Text = active
            ? $"🚨 ĐANG TẠM CHẶN KẾT NỐI MẠNG ({_controller.CurrentQuarantineState})\nLý do: {_controller.QuarantineReason}"
            : "✅ Kết nối mạng máy nội bộ đang hoạt động bình thường (Không bị cách ly).";
        _lblQuarantineStatus.ForeColor = active ? Color.Firebrick : Color.ForestGreen;
    }

    private void SaveEngineConfig()
    {
        var cfg = _controller.Config;
        cfg.EnableDefender = _chkDefender.Checked;
        cfg.EnableVirusTotal = _chkVirusTotal.Checked;
        cfg.VirusTotalApiKey = _txtVtApiKey.Text.Trim();
        _controller.SaveConfig(cfg);
        MessageBox.Show("Đã lưu cấu hình Engine quét tệp.", "Thành công", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void ChangeAppPassword()
    {
        try
        {
            var newCred = _controller.PasswordService.CreateCredential(_txtNewPassword.Text);
            _controller.AuditStore.SaveAppPasswordCredential(newCred);
            _controller.AuditStore.AppendAuditEvent("AUTH_PASSWORD_CHANGED", _authProof.ApproverIdentity, "", new { note = "Đã đổi mật khẩu ứng dụng (PBKDF2-SHA256)." });
            _txtNewPassword.Clear();
            MessageBox.Show("Đã cập nhật mật khẩu ứng dụng mới thành công.", "Xác thực", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "Lỗi mật khẩu", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private static Button MakeBtn(string text, Color back, Action onClick)
    {
        var btn = new Button
        {
            Text = text,
            AutoSize = true,
            Height = 32,
            Padding = new Padding(8, 2, 8, 2),
            BackColor = back,
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat,
            Cursor = Cursors.Hand
        };
        btn.FlatAppearance.BorderSize = 0;
        btn.Click += (_, _) => onClick();
        return btn;
    }

    private static Button MakeBtn(string text, Color back, Func<Task> onClickAsync)
    {
        var btn = new Button
        {
            Text = text,
            AutoSize = true,
            Height = 32,
            Padding = new Padding(8, 2, 8, 2),
            BackColor = back,
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat,
            Cursor = Cursors.Hand
        };
        btn.FlatAppearance.BorderSize = 0;
        btn.Click += async (_, _) => await onClickAsync();
        return btn;
    }
}
