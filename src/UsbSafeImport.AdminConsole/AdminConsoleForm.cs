using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Linq;
using System.Media;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.AspNetCore.Builder;
using UsbSafeImport.AdminServer.Services;
using UsbSafeImport.Contracts;

namespace UsbSafeImport.AdminConsole;

/// <summary>
/// Dedicated Windows Desktop Management Software for the Central Admin SOC:
/// - Hosts the embedded ASP.NET Core SOC server in-process (default port 5080)
/// - Receives instant real-time unknown USB alerts from internal endpoints (with sound + system tray alert + flashing banner)
/// - Enforces & monitors temporary Host Network Quarantine (Isolation)
/// - Full Investigation workflow: forensics card, timeline notes, remote diagnostics, Approve/Reject & Release Quarantine
/// </summary>
public sealed class AdminConsoleForm : Form
{
    // Dark SOC Palette
    private static readonly Color BgDark = Color.FromArgb(11, 17, 32);
    private static readonly Color Surface = Color.FromArgb(17, 24, 39);
    private static readonly Color SurfaceAlt = Color.FromArgb(30, 41, 59);
    private static readonly Color BorderColor = Color.FromArgb(51, 65, 85);
    private static readonly Color TextPrimary = Color.FromArgb(241, 245, 249);
    private static readonly Color TextMuted = Color.FromArgb(148, 163, 184);
    private static readonly Color AccentBlue = Color.FromArgb(37, 99, 235);
    private static readonly Color AccentRed = Color.FromArgb(220, 38, 38);
    private static readonly Color AccentAmber = Color.FromArgb(217, 119, 6);
    private static readonly Color AccentGreen = Color.FromArgb(22, 163, 74);
    private static readonly Color AccentTeal = Color.FromArgb(13, 148, 136);

    private readonly string[] _launchArgs;
    private WebApplication? _webApp;
    private SocStore? _store;
    private SocEventHub? _hub;
    private CancellationTokenSource? _serverCts;
    private string _listenDisplayUrl = "http://localhost:5080";
    private int _port = 5080;

    private readonly NotifyIcon _trayIcon;
    private readonly System.Windows.Forms.Timer _refreshTimer;

    // Header & Banner
    private Label _lblServerStatus = null!;
    private TextBox _txtAdminName = null!;
    private Panel _alertBanner = null!;
    private Label _lblAlertBanner = null!;

    // KPI Cards
    private Label _lblKpiOnline = null!;
    private Label _lblKpiOpen = null!;
    private Label _lblKpiQuarantined = null!;
    private Label _lblKpiResolved = null!;

    // Tab 1: Incidents & Investigation
    private DataGridView _dgvIncidents = null!;
    private Label _lblDetailHeader = null!;
    private RichTextBox _rtbForensics = null!;
    private RichTextBox _rtbTimeline = null!;
    private TextBox _txtNoteInput = null!;
    private TextBox _txtResolveSummary = null!;
    private CheckBox _chkReleaseOnResolve = null!;
    private Panel _detailContentPanel = null!;
    private Label _lblDetailEmpty = null!;

    // Tab 2: Endpoints
    private DataGridView _dgvEndpoints = null!;

    // Tab 3: Remote Commands
    private DataGridView _dgvCommands = null!;

    // Data cache
    private List<IncidentRecord> _incidents = new();
    private List<EndpointInfo> _endpoints = new();
    private List<RemoteCommand> _commands = new();
    private string? _selectedIncidentId;

    public AdminConsoleForm(string[] args)
    {
        _launchArgs = args;

        Text = "USB Safe Import — Phần Mềm Quản Trị Trung Tâm (Admin SOC Console)";
        Size = new Size(1380, 860);
        MinimumSize = new Size(1120, 700);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = BgDark;
        ForeColor = TextPrimary;
        Font = new Font("Segoe UI", 9.5f);

        _trayIcon = new NotifyIcon
        {
            Icon = SystemIcons.Shield,
            Text = "USB Safe Import — Admin SOC Console",
            Visible = true
        };

        BuildUi();

        _refreshTimer = new System.Windows.Forms.Timer { Interval = 3000 };
        _refreshTimer.Tick += (_, _) => RefreshAllData();

        Load += async (_, _) => await StartEmbeddedSocServerAsync();
        FormClosing += async (_, _) => await ShutdownServerAsync();
    }

    private void BuildUi()
    {
        // --- TOP HEADER BAR ---
        var header = new Panel
        {
            Dock = DockStyle.Top,
            Height = 72,
            BackColor = Color.FromArgb(15, 23, 42),
            Padding = new Padding(16, 10, 16, 10)
        };

        var lblTitle = new Label
        {
            Text = "🛡 USB SAFE IMPORT — PHẦN MỀM QUẢN TRỊ & PHẢN ỨNG SỰ CỐ (ADMIN SOC)",
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 12.5f, FontStyle.Bold),
            AutoSize = true,
            Location = new Point(16, 12)
        };

        _lblServerStatus = new Label
        {
            Text = "⏳ Đang khởi động dịch vụ nhận cảnh báo máy nội bộ...",
            ForeColor = Color.LightSkyBlue,
            Font = new Font("Segoe UI", 9f),
            AutoSize = true,
            Location = new Point(18, 42)
        };

        var headerRight = new FlowLayoutPanel
        {
            Dock = DockStyle.Right,
            Width = 790,
            FlowDirection = FlowDirection.RightToLeft,
            Padding = new Padding(0, 12, 4, 0),
            BackColor = Color.Transparent
        };

        var btnOpenWeb = MakeBtn("🌐 Bản Web", SurfaceAlt, () =>
        {
            try { Process.Start(new ProcessStartInfo($"http://localhost:{_port}") { UseShellExecute = true }); }
            catch (Exception ex) { MessageBox.Show(ex.Message); }
        });
        var btnResetDemo = MakeBtn("🗑 Xóa dữ liệu Demo", AccentRed, () => ResetAllSocData());
        var btnRefresh = MakeBtn("↻ Làm mới", SurfaceAlt, () => RefreshAllData());
        var btnSimAlert = MakeBtn("⚡ Mô phỏng USB lạ", AccentAmber, () => SimulateUnknownUsbAlert());

        _txtAdminName = new TextBox
        {
            Text = "Admin SOC",
            Width = 115,
            Height = 30,
            BackColor = Surface,
            ForeColor = TextPrimary,
            BorderStyle = BorderStyle.FixedSingle,
            Margin = new Padding(6, 5, 6, 0)
        };
        var lblAdmin = new Label
        {
            Text = "Admin:",
            ForeColor = TextMuted,
            AutoSize = true,
            Margin = new Padding(4, 9, 2, 0)
        };

        headerRight.Controls.AddRange(new Control[] { btnOpenWeb, btnResetDemo, btnRefresh, btnSimAlert, _txtAdminName, lblAdmin });
        header.Controls.AddRange(new Control[] { lblTitle, _lblServerStatus, headerRight });

        // --- CRITICAL ALERT BANNER ---
        _alertBanner = new Panel
        {
            Dock = DockStyle.Top,
            Height = 44,
            BackColor = Color.FromArgb(153, 27, 27),
            Visible = false,
            Padding = new Padding(16, 8, 16, 8)
        };
        _lblAlertBanner = new Label
        {
            Text = "🚨 CẢNH BÁO KHẨN CẤP: Đang có sự cố USB lạ chưa làm rõ — máy nội bộ đang bị tạm thời chặn kết nối mạng!",
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleLeft
        };
        _alertBanner.Controls.Add(_lblAlertBanner);

        // --- KPI CARDS ROW ---
        var kpiTable = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            Height = 96,
            ColumnCount = 4,
            RowCount = 1,
            Padding = new Padding(14, 12, 14, 8),
            BackColor = BgDark
        };
        for (int i = 0; i < 4; i++) kpiTable.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25));

        kpiTable.Controls.Add(BuildKpiCard("MÁY NỘI BỘ ONLINE", Color.FromArgb(96, 165, 250), out _lblKpiOnline), 0, 0);
        kpiTable.Controls.Add(BuildKpiCard("CẢNH BÁO USB LẠ ĐANG MỞ", Color.FromArgb(248, 113, 113), out _lblKpiOpen), 1, 0);
        kpiTable.Controls.Add(BuildKpiCard("MÁY ĐANG TẠM CHẶN KẾT NỐI", Color.FromArgb(251, 191, 36), out _lblKpiQuarantined), 2, 0);
        kpiTable.Controls.Add(BuildKpiCard("SỰ CỐ ĐÃ ĐIỀU TRA & LÀM RÕ", Color.FromArgb(52, 211, 153), out _lblKpiResolved), 3, 0);

        // --- MAIN TABS ---
        var tabs = new TabControl
        {
            Dock = DockStyle.Fill,
            Padding = new Point(16, 8),
            Font = new Font("Segoe UI", 9.8f, FontStyle.Bold)
        };
        tabs.TabPages.Add(BuildIncidentsTab());
        tabs.TabPages.Add(BuildEndpointsTab());
        tabs.TabPages.Add(BuildCommandsTab());

        var contentHost = new Panel { Dock = DockStyle.Fill, Padding = new Padding(14, 0, 14, 12), BackColor = BgDark };
        contentHost.Controls.Add(tabs);

        Controls.Add(contentHost);
        Controls.Add(kpiTable);
        Controls.Add(_alertBanner);
        Controls.Add(header);
    }

    private Panel BuildKpiCard(string title, Color valueColor, out Label valueLabel)
    {
        var card = new Panel
        {
            Dock = DockStyle.Fill,
            BackColor = Surface,
            Margin = new Padding(6, 0, 6, 0),
            Padding = new Padding(14, 10, 14, 8)
        };
        card.Paint += (_, e) =>
        {
            using var pen = new Pen(BorderColor, 1);
            e.Graphics.DrawRectangle(pen, 0, 0, card.Width - 1, card.Height - 1);
        };

        var lblT = new Label
        {
            Text = title,
            ForeColor = TextMuted,
            Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
            Dock = DockStyle.Top,
            Height = 20
        };
        valueLabel = new Label
        {
            Text = "0",
            ForeColor = valueColor,
            Font = new Font("Segoe UI", 22f, FontStyle.Bold),
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleLeft
        };
        card.Controls.Add(valueLabel);
        card.Controls.Add(lblT);
        return card;
    }

    private TabPage BuildIncidentsTab()
    {
        var tab = new TabPage("🚨 Cảnh báo USB lạ & Điều tra làm rõ")
        {
            BackColor = BgDark,
            Padding = new Padding(6)
        };

        var split = new SplitContainer
        {
            Dock = DockStyle.Fill,
            Orientation = Orientation.Vertical,
            SplitterDistance = 710,
            BackColor = BorderColor,
            SplitterWidth = 5
        };

        // LEFT: Incidents table
        var leftPanel = new Panel { Dock = DockStyle.Fill, BackColor = Surface, Padding = new Padding(8) };
        leftPanel.Controls.Add(new Label
        {
            Text = "DANH SÁCH CẢNH BÁO USB LẠ TỪ MÁY NỘI BỘ (Click để điều tra)",
            Dock = DockStyle.Top,
            Height = 28,
            ForeColor = TextPrimary,
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold)
        });

        _dgvIncidents = CreateStyledGrid();
        _dgvIncidents.Columns.Add("Id", "Mã sự cố");
        _dgvIncidents.Columns.Add("Time", "Thời điểm");
        _dgvIncidents.Columns.Add("Host", "Máy nội bộ / User / IP");
        _dgvIncidents.Columns.Add("Usb", "Thiết bị USB lạ");
        _dgvIncidents.Columns.Add("Status", "Trạng thái điều tra");
        _dgvIncidents.Columns.Add("Quarantine", "Tạm chặn kết nối");
        _dgvIncidents.SelectionChanged += (_, _) => OnIncidentSelected();

        leftPanel.Controls.Add(_dgvIncidents);
        _dgvIncidents.BringToFront();
        split.Panel1.Controls.Add(leftPanel);

        // RIGHT: Investigation & Containment Drawer
        var rightPanel = new Panel { Dock = DockStyle.Fill, BackColor = Surface, Padding = new Padding(12) };

        _lblDetailHeader = new Label
        {
            Text = "CHI TIẾT ĐIỀU TRA & PHẢN ỨNG SỰ CỐ",
            Dock = DockStyle.Top,
            Height = 30,
            ForeColor = Color.FromArgb(147, 197, 253),
            Font = new Font("Segoe UI", 10.5f, FontStyle.Bold)
        };

        _lblDetailEmpty = new Label
        {
            Text = "Chọn một cảnh báo USB lạ ở bảng bên trái để xem thông tin phần cứng (VID/PID/Serial/Composite HID), theo dõi trạng thái tạm chặn kết nối mạng, ghi chú điều tra và ra quyết định Duyệt hoặc Khóa cứng.",
            Dock = DockStyle.Fill,
            ForeColor = TextMuted,
            Font = new Font("Segoe UI", 9.5f, FontStyle.Regular),
            Padding = new Padding(4, 18, 4, 4)
        };

        _detailContentPanel = new Panel { Dock = DockStyle.Fill, Visible = false, AutoScroll = true };

        var detailLayout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 5
        };
        detailLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 152)); // Forensics info
        detailLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 48));  // Quick containment actions
        detailLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));  // Timeline
        detailLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 40));  // Add note row
        detailLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 145)); // Resolution box

        // 1. Forensics box
        _rtbForensics = new RichTextBox
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            BackColor = SurfaceAlt,
            ForeColor = TextPrimary,
            BorderStyle = BorderStyle.FixedSingle,
            Font = new Font("Consolas", 9.2f)
        };

        // 2. Quick containment buttons
        var containmentBar = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.LeftToRight,
            Padding = new Padding(0, 6, 0, 0)
        };
        containmentBar.Controls.Add(MakeBtn("🔍 Bắt đầu điều tra", AccentBlue, () => StartInvestigatingSelected()));
        containmentBar.Controls.Add(MakeBtn("🔒 Tạm chặn kết nối", AccentRed, () => QuarantineSelected()));
        containmentBar.Controls.Add(MakeBtn("🔓 Gỡ chặn kết nối", AccentTeal, () => ReleaseQuarantineSelected()));
        containmentBar.Controls.Add(MakeBtn("📊 Chẩn đoán", SurfaceAlt, () => RequestDiagnosticsSelected()));
        containmentBar.Controls.Add(MakeBtn("🗑 Xóa sự cố", Color.FromArgb(127, 29, 29), () => DeleteSelectedIncident()));

        // 3. Timeline
        var timelineGrp = new GroupBox
        {
            Text = "Nhật ký điều tra làm rõ (Timeline)",
            Dock = DockStyle.Fill,
            ForeColor = TextMuted,
            Font = new Font("Segoe UI", 9f, FontStyle.Bold),
            Padding = new Padding(6)
        };
        _rtbTimeline = new RichTextBox
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            BackColor = BgDark,
            ForeColor = TextPrimary,
            BorderStyle = BorderStyle.None,
            Font = new Font("Segoe UI", 9f)
        };
        timelineGrp.Controls.Add(_rtbTimeline);

        // 4. Add note bar
        var noteBar = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1, Padding = new Padding(0, 4, 0, 2) };
        noteBar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        noteBar.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 118));
        _txtNoteInput = new TextBox
        {
            Dock = DockStyle.Fill,
            BackColor = BgDark,
            ForeColor = TextPrimary,
            PlaceholderText = "Ghi chú kết quả xác minh (VD: Đã liên hệ nhân viên xác nhận nguồn gốc USB)...",
            Font = new Font("Segoe UI", 9.2f)
        };
        var btnAddNote = MakeBtn("+ Ghi chú", AccentBlue, () => AddNoteToSelected());
        btnAddNote.Dock = DockStyle.Fill;
        noteBar.Controls.Add(_txtNoteInput, 0, 0);
        noteBar.Controls.Add(btnAddNote, 1, 0);

        // 5. Resolution box
        var resolveGrp = new GroupBox
        {
            Text = "Kết luận sau điều tra & Đóng sự cố",
            Dock = DockStyle.Fill,
            ForeColor = Color.FromArgb(251, 191, 36),
            Font = new Font("Segoe UI", 9f, FontStyle.Bold),
            Padding = new Padding(8)
        };
        _txtResolveSummary = new TextBox
        {
            Location = new Point(10, 22),
            Size = new Size(560, 42),
            Multiline = true,
            Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
            BackColor = BgDark,
            ForeColor = TextPrimary,
            PlaceholderText = "Nhập kết luận làm rõ (VD: USB công vụ đã xác minh / USB cá nhân trái phép)...",
            Font = new Font("Segoe UI", 9f)
        };
        _chkReleaseOnResolve = new CheckBox
        {
            Text = "Đồng thời gửi lệnh Gỡ tạm chặn kết nối mạng (Release Quarantine) cho máy nội bộ",
            Location = new Point(10, 70),
            Size = new Size(550, 24),
            Checked = true,
            ForeColor = TextPrimary,
            Font = new Font("Segoe UI", 9f, FontStyle.Regular)
        };
        var resolveBtns = new FlowLayoutPanel
        {
            Location = new Point(8, 98),
            Size = new Size(560, 38),
            Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right
        };
        resolveBtns.Controls.Add(MakeBtn("✅ Duyệt USB (Allow) & Đóng sự cố", AccentGreen, () => ResolveSelected(approveDevice: true)));
        resolveBtns.Controls.Add(MakeBtn("⛔ Khóa cứng USB (Reject) & Đóng sự cố", AccentRed, () => ResolveSelected(approveDevice: false)));

        resolveGrp.Controls.AddRange(new Control[] { _txtResolveSummary, _chkReleaseOnResolve, resolveBtns });

        detailLayout.Controls.Add(_rtbForensics, 0, 0);
        detailLayout.Controls.Add(containmentBar, 0, 1);
        detailLayout.Controls.Add(timelineGrp, 0, 2);
        detailLayout.Controls.Add(noteBar, 0, 3);
        detailLayout.Controls.Add(resolveGrp, 0, 4);

        _detailContentPanel.Controls.Add(detailLayout);

        rightPanel.Controls.Add(_detailContentPanel);
        rightPanel.Controls.Add(_lblDetailEmpty);
        rightPanel.Controls.Add(_lblDetailHeader);
        split.Panel2.Controls.Add(rightPanel);

        tab.Controls.Add(split);
        return tab;
    }

    private TabPage BuildEndpointsTab()
    {
        var tab = new TabPage("💻 Máy nội bộ (Endpoints)")
        {
            BackColor = BgDark,
            Padding = new Padding(8)
        };

        var panel = new Panel { Dock = DockStyle.Fill, BackColor = Surface, Padding = new Padding(10) };

        var bar = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 44, Padding = new Padding(0, 2, 0, 6) };
        bar.Controls.Add(MakeBtn("🔒 Tạm chặn kết nối máy đang chọn", AccentRed, () => DirectEndpointAction(RemoteCommandType.QuarantineHost)));
        bar.Controls.Add(MakeBtn("🔓 Gỡ chặn kết nối máy đang chọn", AccentGreen, () => DirectEndpointAction(RemoteCommandType.ReleaseQuarantine)));
        bar.Controls.Add(MakeBtn("📊 Thu thập chẩn đoán máy đang chọn", AccentBlue, () => DirectEndpointAction(RemoteCommandType.CollectDiagnostics)));
        bar.Controls.Add(MakeBtn("🗑 Xóa máy đang chọn", Color.FromArgb(127, 29, 29), () => DeleteSelectedEndpoint()));

        _dgvEndpoints = CreateStyledGrid();
        _dgvEndpoints.Columns.Add("EndpointId", "Máy nội bộ");
        _dgvEndpoints.Columns.Add("UserIp", "Người dùng / IP");
        _dgvEndpoints.Columns.Add("Online", "Trạng thái");
        _dgvEndpoints.Columns.Add("Quarantine", "Cách ly mạng (Quarantine)");
        _dgvEndpoints.Columns.Add("Policy", "Chính sách đang áp");
        _dgvEndpoints.Columns.Add("Devices", "USB gắn");
        _dgvEndpoints.Columns.Add("Heartbeat", "Heartbeat gần nhất");

        panel.Controls.Add(_dgvEndpoints);
        panel.Controls.Add(bar);
        tab.Controls.Add(panel);
        return tab;
    }

    private TabPage BuildCommandsTab()
    {
        var tab = new TabPage("📡 Nhật ký lệnh điều khiển từ xa")
        {
            BackColor = BgDark,
            Padding = new Padding(8)
        };

        var panel = new Panel { Dock = DockStyle.Fill, BackColor = Surface, Padding = new Padding(10) };
        _dgvCommands = CreateStyledGrid();
        _dgvCommands.Columns.Add("CmdId", "Mã lệnh");
        _dgvCommands.Columns.Add("Time", "Thời điểm");
        _dgvCommands.Columns.Add("Target", "Máy nội bộ đích");
        _dgvCommands.Columns.Add("Type", "Loại lệnh");
        _dgvCommands.Columns.Add("Issuer", "Người phát lệnh");
        _dgvCommands.Columns.Add("Status", "Trạng thái");
        _dgvCommands.Columns.Add("Ack", "Xác nhận từ máy trạm");

        panel.Controls.Add(_dgvCommands);
        tab.Controls.Add(panel);
        return tab;
    }

    // --- Embedded Server Lifecycle ---

    private async Task StartEmbeddedSocServerAsync()
    {
        try
        {
            string lanIp = GetLocalLanIp();
            _port = int.TryParse(Environment.GetEnvironmentVariable("USBSAFE_ADMIN_PORT"), out var p) ? p : 5080;

            var built = SocWebServerHost.BuildServer(
                args: _launchArgs,
                port: _port,
                bindHost: "0.0.0.0",
                advertiseHostOverride: lanIp);

            _webApp = built.App;
            _store = built.Store;
            _hub = built.Hub;
            _listenDisplayUrl = $"http://{lanIp}:{_port} (localhost:{_port})";

            _hub.OnEventBroadcast += HandleRealTimeSocEvent;

            _serverCts = new CancellationTokenSource();
            await _webApp.StartAsync(_serverCts.Token);

            _lblServerStatus.Text = $"🟢 Máy chủ Admin SOC đang chạy nhúng tại {_listenDisplayUrl} — sẵn sàng nhận cảnh báo máy nội bộ!";
            _lblServerStatus.ForeColor = Color.FromArgb(52, 211, 153);

            RefreshAllData();
            _refreshTimer.Start();
        }
        catch (Exception ex)
        {
            _lblServerStatus.Text = $"⚠ Không thể mở cổng {_port} (có thể đang có 1 phiên bản Admin SOC khác đang chạy): {ex.Message}";
            _lblServerStatus.ForeColor = Color.FromArgb(251, 191, 36);
            MessageBox.Show(
                $"Không thể khởi chạy máy chủ Admin SOC trên cổng {_port}:\n{ex.Message}\n\nHãy đóng tiến trình đang chiếm cổng {_port} rồi mở lại ứng dụng.",
                "Lỗi cổng Admin SOC",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
        }
    }

    private async Task ShutdownServerAsync()
    {
        _refreshTimer.Stop();
        if (_hub != null) _hub.OnEventBroadcast -= HandleRealTimeSocEvent;
        _trayIcon.Visible = false;
        _trayIcon.Dispose();

        try
        {
            if (_webApp != null)
            {
                using var stopCts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                await _webApp.StopAsync(stopCts.Token);
                await _webApp.DisposeAsync();
            }
            _store?.Dispose();
        }
        catch { }
    }

    private void HandleRealTimeSocEvent(string eventType, object data)
    {
        SafeUiInvoke(() =>
        {
            if (eventType == "incident_alert")
            {
                try { SystemSounds.Exclamation.Play(); } catch { }
                _trayIcon.ShowBalloonTip(
                    5000,
                    "🚨 CẢNH BÁO USB LẠ NỘI BỘ!",
                    "Phát hiện USB lạ cắm vào máy nội bộ! Hệ thống đã phát lệnh tạm thời chặn kết nối mạng chờ Admin điều tra.",
                    ToolTipIcon.Error);
            }
            RefreshAllData();
        });
    }

    // --- UI Data Refresh ---

    private void RefreshAllData()
    {
        if (_store == null) return;

        _incidents = _store.GetAllIncidents();
        _endpoints = _store.GetAllEndpoints();
        _commands = _store.GetAllCommands(100);

        int online = _endpoints.Count(e => e.IsOnline);
        int openInc = _incidents.Count(i => i.Status is IncidentStatus.New or IncidentStatus.Quarantined or IncidentStatus.Investigating);
        int quarantined = _endpoints.Count(e => e.QuarantineState is QuarantineState.ActiveFirewall or QuarantineState.ActiveSimulated);
        int resolved = _incidents.Count(i => i.Status is IncidentStatus.ResolvedApproved or IncidentStatus.ResolvedRejected);

        _lblKpiOnline.Text = online.ToString();
        _lblKpiOpen.Text = openInc.ToString();
        _lblKpiQuarantined.Text = quarantined.ToString();
        _lblKpiResolved.Text = resolved.ToString();

        _alertBanner.Visible = openInc > 0;
        if (openInc > 0)
        {
            _lblAlertBanner.Text = $"🚨 CẢNH BÁO KHẨN CẤP: Có {openInc} sự cố USB lạ đang chờ điều tra làm rõ — {quarantined} máy nội bộ đang bị TẠM CHẶN KẾT NỐI MẠNG!";
        }

        BindIncidentsGrid();
        BindEndpointsGrid();
        BindCommandsGrid();
        RenderSelectedIncidentDetail();
    }

    private void BindIncidentsGrid()
    {
        string? keepId = _selectedIncidentId ?? (_incidents.Count > 0 ? _incidents[0].IncidentId : null);
        _dgvIncidents.SelectionChanged -= OnIncidentSelectedHandler;
        _dgvIncidents.Rows.Clear();

        int rowToSelect = -1;
        for (int i = 0; i < _incidents.Count; i++)
        {
            var inc = _incidents[i];
            string usbTitle = inc.Device.FriendlyName + (inc.Device.IsComposite ? " [Composite HID!]" : "");
            int idx = _dgvIncidents.Rows.Add(
                inc.IncidentId,
                inc.CreatedUtc.ToLocalTime().ToString("HH:mm:ss dd/MM"),
                $"{inc.MachineName} ({inc.IpAddress})\n{inc.UserName}",
                usbTitle,
                FormatIncidentStatus(inc.Status),
                FormatQuarantineState(inc.QuarantineState));

            var row = _dgvIncidents.Rows[idx];
            row.Cells["Status"].Style.ForeColor = inc.Status switch
            {
                IncidentStatus.New or IncidentStatus.Quarantined => Color.FromArgb(252, 165, 165),
                IncidentStatus.Investigating => Color.FromArgb(253, 224, 71),
                IncidentStatus.ResolvedApproved => Color.FromArgb(110, 231, 183),
                _ => Color.FromArgb(147, 197, 253)
            };
            row.Cells["Quarantine"].Style.ForeColor = inc.QuarantineState is QuarantineState.ActiveFirewall or QuarantineState.ActiveSimulated
                ? Color.FromArgb(252, 165, 165)
                : Color.FromArgb(110, 231, 183);

            if (keepId != null && inc.IncidentId == keepId)
                rowToSelect = idx;
        }

        if (rowToSelect >= 0)
        {
            _dgvIncidents.Rows[rowToSelect].Selected = true;
            _selectedIncidentId = _incidents[rowToSelect].IncidentId;
        }

        _dgvIncidents.SelectionChanged += OnIncidentSelectedHandler;
    }

    private void OnIncidentSelectedHandler(object? sender, EventArgs e) => OnIncidentSelected();

    private void OnIncidentSelected()
    {
        if (_dgvIncidents.SelectedRows.Count == 0) return;
        int idx = _dgvIncidents.SelectedRows[0].Index;
        if (idx >= 0 && idx < _incidents.Count)
        {
            _selectedIncidentId = _incidents[idx].IncidentId;
            RenderSelectedIncidentDetail();
        }
    }

    private void RenderSelectedIncidentDetail()
    {
        var inc = _incidents.FirstOrDefault(x => x.IncidentId == _selectedIncidentId);
        if (inc == null)
        {
            _lblDetailEmpty.Visible = true;
            _detailContentPanel.Visible = false;
            return;
        }

        _lblDetailEmpty.Visible = false;
        _detailContentPanel.Visible = true;
        _lblDetailHeader.Text = $"ĐIỀU TRA SỰ CỐ {inc.IncidentId}  •  {FormatIncidentStatus(inc.Status).ToUpperInvariant()}";

        var sb = new StringBuilder();
        sb.AppendLine($"Máy nội bộ     : {inc.MachineName}   |   IP: {inc.IpAddress}   |   User: {inc.UserName}");
        sb.AppendLine($"Thiết bị USB   : {inc.Device.FriendlyName}");
        sb.AppendLine($"Định danh HW   : VID_{inc.Device.Vid}  •  PID_{inc.Device.Pid}  •  Serial: {(string.IsNullOrWhiteSpace(inc.Device.SerialNumber) ? "(Không ổn định)" : inc.Device.SerialNumber)}");
        sb.AppendLine($"PnP Instance   : {inc.Device.PnpInstanceId}");
        sb.AppendLine($"Phân loại      : {(inc.Device.IsComposite ? "⚠ NGUY HIỂM: THIẾT BỊ TỔNG HỢP (Storage + HID / BadUSB)" : "USB Mass Storage")}");
        sb.AppendLine($"Chặn cục bộ    : {inc.LocalActionTaken}");
        sb.AppendLine($"Cách ly mạng   : {FormatQuarantineState(inc.QuarantineState)}");
        _rtbForensics.Text = sb.ToString();

        var tSb = new StringBuilder();
        foreach (var n in inc.Notes)
        {
            tSb.AppendLine($"[{n.TimestampUtc.ToLocalTime():HH:mm:ss dd/MM}] {n.Author}:");
            tSb.AppendLine($"   {n.Content}");
            tSb.AppendLine();
        }
        _rtbTimeline.Text = tSb.ToString().TrimEnd();
        _rtbTimeline.SelectionStart = _rtbTimeline.TextLength;
        _rtbTimeline.ScrollToCaret();
    }

    private void BindEndpointsGrid()
    {
        _dgvEndpoints.Rows.Clear();
        foreach (var ep in _endpoints)
        {
            int idx = _dgvEndpoints.Rows.Add(
                ep.MachineName,
                $"{ep.UserName} ({ep.IpAddress})",
                ep.IsOnline ? "🟢 Online" : "⚪ Offline",
                FormatQuarantineState(ep.QuarantineState),
                string.IsNullOrWhiteSpace(ep.AppliedPolicySummary) ? "Mặc định" : ep.AppliedPolicySummary,
                ep.ConnectedDevices.Count.ToString(),
                ep.LastHeartbeatUtc.ToLocalTime().ToString("HH:mm:ss dd/MM"));

            var row = _dgvEndpoints.Rows[idx];
            row.Cells["Quarantine"].Style.ForeColor = ep.QuarantineState is QuarantineState.ActiveFirewall or QuarantineState.ActiveSimulated
                ? Color.FromArgb(252, 165, 165)
                : Color.FromArgb(110, 231, 183);
        }
    }

    private void BindCommandsGrid()
    {
        _dgvCommands.Rows.Clear();
        foreach (var c in _commands)
        {
            int idx = _dgvCommands.Rows.Add(
                c.CommandId,
                c.IssuedUtc.ToLocalTime().ToString("HH:mm:ss"),
                c.EndpointId,
                FormatCommandType(c.Type),
                c.IssuedBy,
                c.Status,
                string.IsNullOrWhiteSpace(c.AckMessage) ? c.Reason : c.AckMessage);

            var row = _dgvCommands.Rows[idx];
            row.Cells["Status"].Style.ForeColor = c.Status == "Completed"
                ? Color.FromArgb(110, 231, 183)
                : (c.Status == "Failed" ? Color.FromArgb(252, 165, 165) : Color.FromArgb(253, 224, 71));
        }
    }

    // --- Admin Actions ---

    private string AdminName => string.IsNullOrWhiteSpace(_txtAdminName.Text) ? "Admin SOC" : _txtAdminName.Text.Trim();

    private void SimulateUnknownUsbAlert()
    {
        if (_store == null) return;
        var resp = SocWebServerHost.CreateDemoAlert(_store);
        _selectedIncidentId = resp.Incident.IncidentId;
        RefreshAllData();
    }

    private void ResetAllSocData()
    {
        if (_store == null) return;
        var confirm = MessageBox.Show(
            "Xóa toàn bộ dữ liệu cảnh báo USB lạ, danh sách máy trạm và nhật ký lệnh từ xa trên Admin SOC?\n(Các máy nội bộ đang bật sẽ tự kết nối lại qua heartbeat sau 3 giây.)",
            "Xác nhận xóa dữ liệu Demo SOC",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning);
        if (confirm != DialogResult.Yes) return;

        _selectedIncidentId = null;
        _store.ResetAllData();
        RefreshAllData();
    }

    private void DeleteSelectedIncident()
    {
        if (_store == null || string.IsNullOrEmpty(_selectedIncidentId)) return;
        var confirm = MessageBox.Show(
            $"Xóa vĩnh viễn sự cố '{_selectedIncidentId}' khỏi danh sách Admin SOC?",
            "Xóa sự cố",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Question);
        if (confirm != DialogResult.Yes) return;

        _store.DeleteIncident(_selectedIncidentId);
        _selectedIncidentId = null;
        RefreshAllData();
    }

    private void DeleteSelectedEndpoint()
    {
        if (_store == null || _dgvEndpoints.SelectedRows.Count == 0)
        {
            MessageBox.Show("Hãy chọn một máy nội bộ để xóa.", "Xóa máy trạm", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        int idx = _dgvEndpoints.SelectedRows[0].Index;
        if (idx < 0 || idx >= _endpoints.Count) return;
        var ep = _endpoints[idx];
        var confirm = MessageBox.Show($"Xóa máy '{ep.MachineName}' khỏi danh sách Endpoints?", "Xóa máy nội bộ", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
        if (confirm != DialogResult.Yes) return;

        _store.DeleteEndpoint(ep.EndpointId);
        RefreshAllData();
    }

    private void StartInvestigatingSelected()
    {
        if (_store == null || string.IsNullOrEmpty(_selectedIncidentId)) return;
        _store.StartInvestigation(_selectedIncidentId, AdminName, "Admin tiếp nhận điều tra nguồn gốc USB và lịch sử máy trạm.");
        RefreshAllData();
    }

    private void QuarantineSelected()
    {
        if (_store == null || string.IsNullOrEmpty(_selectedIncidentId)) return;
        _store.TriggerQuarantine(_selectedIncidentId, AdminName, "Admin kích hoạt tạm chặn kết nối mạng trong quá trình điều tra làm rõ.");
        RefreshAllData();
    }

    private void ReleaseQuarantineSelected()
    {
        if (_store == null || string.IsNullOrEmpty(_selectedIncidentId)) return;
        _store.ReleaseQuarantine(_selectedIncidentId, AdminName, "Admin gỡ tạm chặn kết nối mạng sau khi kiểm tra.");
        RefreshAllData();
    }

    private void RequestDiagnosticsSelected()
    {
        if (_store == null || string.IsNullOrEmpty(_selectedIncidentId)) return;
        var inc = _incidents.FirstOrDefault(x => x.IncidentId == _selectedIncidentId);
        if (inc == null) return;
        _store.EnqueueDiagnosticsCommand(inc.EndpointId, AdminName);
        _store.AddNote(inc.IncidentId, AdminName, "Đã gửi yêu cầu thu thập chẩn đoán thiết bị USB/HID từ xa tới máy nội bộ.");
        RefreshAllData();
    }

    private void AddNoteToSelected()
    {
        if (_store == null || string.IsNullOrEmpty(_selectedIncidentId)) return;
        var text = _txtNoteInput.Text.Trim();
        if (string.IsNullOrEmpty(text)) return;
        _store.AddNote(_selectedIncidentId, AdminName, text);
        _txtNoteInput.Clear();
        RefreshAllData();
    }

    private void ResolveSelected(bool approveDevice)
    {
        if (_store == null || string.IsNullOrEmpty(_selectedIncidentId)) return;
        _store.ResolveIncident(
            _selectedIncidentId,
            approveDevice: approveDevice,
            releaseQuarantine: _chkReleaseOnResolve.Checked,
            adminName: AdminName,
            summary: _txtResolveSummary.Text.Trim());
        _txtResolveSummary.Clear();
        RefreshAllData();
    }

    private void DirectEndpointAction(RemoteCommandType type)
    {
        if (_store == null || _dgvEndpoints.SelectedRows.Count == 0)
        {
            MessageBox.Show("Hãy chọn một máy nội bộ trong danh sách.", "Chọn máy trạm", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        int idx = _dgvEndpoints.SelectedRows[0].Index;
        if (idx < 0 || idx >= _endpoints.Count) return;
        var ep = _endpoints[idx];

        switch (type)
        {
            case RemoteCommandType.QuarantineHost:
                _store.TriggerHostQuarantineDirect(ep.EndpointId, AdminName, "Admin chủ động tạm chặn kết nối mạng máy nội bộ.");
                break;
            case RemoteCommandType.ReleaseQuarantine:
                _store.ReleaseHostQuarantineDirect(ep.EndpointId, AdminName, "Admin gỡ tạm chặn kết nối mạng máy nội bộ.");
                break;
            case RemoteCommandType.CollectDiagnostics:
                _store.EnqueueDiagnosticsCommand(ep.EndpointId, AdminName);
                break;
        }
        RefreshAllData();
    }

    // --- UI Helpers ---

    private static DataGridView CreateStyledGrid()
    {
        var dgv = new DataGridView
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            MultiSelect = false,
            RowHeadersVisible = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = BgDark,
            GridColor = BorderColor,
            BorderStyle = BorderStyle.FixedSingle,
            EnableHeadersVisualStyles = false,
            Font = new Font("Segoe UI", 9f)
        };
        dgv.ColumnHeadersDefaultCellStyle.BackColor = SurfaceAlt;
        dgv.ColumnHeadersDefaultCellStyle.ForeColor = TextMuted;
        dgv.ColumnHeadersDefaultCellStyle.Font = new Font("Segoe UI", 8.8f, FontStyle.Bold);
        dgv.ColumnHeadersHeight = 34;

        dgv.DefaultCellStyle.BackColor = Surface;
        dgv.DefaultCellStyle.ForeColor = TextPrimary;
        dgv.DefaultCellStyle.SelectionBackColor = Color.FromArgb(30, 58, 138);
        dgv.DefaultCellStyle.SelectionForeColor = Color.White;
        dgv.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
        dgv.AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCells;
        return dgv;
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
            Cursor = Cursors.Hand,
            Font = new Font("Segoe UI", 9f, FontStyle.Bold)
        };
        btn.FlatAppearance.BorderSize = 0;
        btn.Click += (_, _) => onClick();
        return btn;
    }

    private void SafeUiInvoke(Action act)
    {
        if (IsDisposed || !IsHandleCreated) return;
        if (InvokeRequired) BeginInvoke(act);
        else act();
    }

    private static string GetLocalLanIp()
    {
        try
        {
            var host = Dns.GetHostEntry(Dns.GetHostName());
            var ip = host.AddressList.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a));
            return ip?.ToString() ?? "127.0.0.1";
        }
        catch { return "127.0.0.1"; }
    }

    private static string FormatIncidentStatus(IncidentStatus s) => s switch
    {
        IncidentStatus.New => "🔴 Cảnh báo mới",
        IncidentStatus.Quarantined => "🔒 Đã tạm chặn kết nối",
        IncidentStatus.Investigating => "🔍 Đang điều tra",
        IncidentStatus.ResolvedApproved => "✅ Đã làm rõ — Duyệt USB",
        IncidentStatus.ResolvedRejected => "⛔ Đã làm rõ — Khóa USB",
        _ => s.ToString()
    };

    private static string FormatQuarantineState(QuarantineState q) => q switch
    {
        QuarantineState.None => "✅ Kết nối bình thường",
        QuarantineState.ActiveSimulated => "🔒 ĐANG CHẶN MẠNG (Mô phỏng)",
        QuarantineState.ActiveFirewall => "🔒 ĐANG CHẶN MẠNG (Firewall)",
        QuarantineState.Releasing => "⏳ Đang gỡ chặn...",
        QuarantineState.Failed => "⚠ Lỗi cách ly",
        _ => q.ToString()
    };

    private static string FormatCommandType(RemoteCommandType t) => t switch
    {
        RemoteCommandType.QuarantineHost => "🔒 QuarantineHost (Chặn mạng)",
        RemoteCommandType.ReleaseQuarantine => "🔓 ReleaseQuarantine (Gỡ chặn)",
        RemoteCommandType.ApproveDevice => "✅ ApproveDevice (Duyệt USB)",
        RemoteCommandType.RejectDevice => "⛔ RejectDevice (Khóa Windows)",
        RemoteCommandType.BlockDevice => "🚫 BlockDevice (Chặn App)",
        RemoteCommandType.CollectDiagnostics => "📊 CollectDiagnostics",
        _ => t.ToString()
    };
}
