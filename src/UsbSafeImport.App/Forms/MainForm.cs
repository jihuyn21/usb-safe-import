using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;
using UsbSafeImport.App.Services;
using UsbSafeImport.Contracts;
using UsbSafeImport.Core.Audit;
using UsbSafeImport.Core.Policy;

namespace UsbSafeImport.App.Forms;

/// <summary>
/// Main standard-user UI following the 3-step safe import flow:
/// Bước 1: Chọn ổ USB -> Bước 2: Chọn tệp -> Bước 3: Kiểm tra, tái tạo CDR và Mở N tệp trong WSB.
/// Also surfaces real-time SOC connection & temporary Network Quarantine status.
/// </summary>
public sealed class MainForm : Form
{
    private readonly EndpointController _controller;

    private Panel _quarantineBanner = null!;
    private Label _lblQuarantineBanner = null!;
    private Label _lblSocStatus = null!;
    private Label _lblStep1Status = null!;

    private DataGridView _dgvUsbDrives = null!;
    private ListBox _lstSelectedFiles = null!;
    private DataGridView _dgvResults = null!;
    private Button _btnPickFiles = null!;
    private Button _btnProcessFiles = null!;
    private Button _btnOpenInWsb = null!;
    private Button _btnExportPdf = null!;
    private Label _lblProgress = null!;

    private List<(UsbDeviceInfo Device, PolicyEvaluationResult Eval)> _devices = new();
    private (UsbDeviceInfo Device, PolicyEvaluationResult Eval)? _selectedUsb;
    private readonly List<string> _selectedSourceFiles = new();
    private List<FileProcessResult> _currentResults = new();
    private ImportSessionRecord? _lastSession;

    public MainForm(EndpointController controller)
    {
        _controller = controller;
        Text = "USB Safe Import — Hệ Thống Quản Lý I/O & Tái Tạo Tệp An Toàn";
        Size = new Size(1240, 820);
        MinimumSize = new Size(1020, 680);
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Segoe UI", 9.5f);
        BackColor = Color.FromArgb(241, 245, 249);

        BuildUi();

        _controller.StateChanged += () => SafeUiInvoke(RefreshUsbAndStatus);
        _controller.NotificationRaised += (msg, isAlert) => SafeUiInvoke(() =>
        {
            _lblProgress.Text = msg;
            _lblProgress.ForeColor = isAlert ? Color.Firebrick : Color.DarkBlue;
        });

        Load += (_, _) => RefreshUsbAndStatus();
    }

    private void BuildUi()
    {
        // Top Header
        var header = new Panel { Dock = DockStyle.Top, Height = 68, BackColor = Color.FromArgb(15, 23, 42), Padding = new Padding(16, 10, 16, 10) };
        var lblTitle = new Label
        {
            Text = "🛡 USB SAFE IMPORT — KIỂM SOÁT THIẾT BỊ I/O, CDR & GIÁM SÁT SOC",
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 12.5f, FontStyle.Bold),
            AutoSize = true,
            Location = new Point(16, 12)
        };
        _lblSocStatus = new Label
        {
            Text = "● Đang kết nối máy chủ Admin SOC...",
            ForeColor = Color.LightSkyBlue,
            Font = new Font("Segoe UI", 9f),
            AutoSize = true,
            Location = new Point(18, 40)
        };

        var headerBtns = new FlowLayoutPanel
        {
            Dock = DockStyle.Right,
            Width = 740,
            FlowDirection = FlowDirection.RightToLeft,
            Padding = new Padding(0, 8, 6, 0),
            BackColor = Color.Transparent
        };
        headerBtns.Controls.Add(MakeBtn("⚙ Quản lý USB & lịch sử", Color.FromArgb(37, 99, 235), () => OpenAdminConsole()));
        headerBtns.Controls.Add(MakeBtn("🗑 Reset Demo", Color.FromArgb(100, 116, 139), async () => await ResetLocalDemoAsync()));
        headerBtns.Controls.Add(MakeBtn("🚨 Mô phỏng USB lạ", Color.FromArgb(220, 38, 38), () => _controller.InjectSimulatedUnknownUsb()));
        headerBtns.Controls.Add(MakeBtn("📁 Gắn USB mẫu Demo", Color.FromArgb(15, 118, 110), () => MountDemoApprovedUsb()));

        header.Controls.AddRange(new Control[] { lblTitle, _lblSocStatus, headerBtns });

        // Red Quarantine Banner (visible ONLY when host network is temporarily blocked!)
        _quarantineBanner = new Panel { Dock = DockStyle.Top, Height = 46, BackColor = Color.FromArgb(185, 28, 28), Visible = false, Padding = new Padding(16, 10, 16, 10) };
        _lblQuarantineBanner = new Label
        {
            Text = "🔒 CẢNH BÁO: MÁY NỘI BỘ ĐANG BỊ TẠM THỜI CHẶN KẾT NỐI MẠNG DO PHÁT HIỆN USB LẠ — CHỜ ADMIN SOC ĐIỀU TRA LÀM RÕ!",
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleLeft
        };
        _quarantineBanner.Controls.Add(_lblQuarantineBanner);

        // Main 3-step layout
        var mainTable = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 4,
            Padding = new Padding(14)
        };
        mainTable.RowStyles.Add(new RowStyle(SizeType.Absolute, 195)); // Step 1: USB
        mainTable.RowStyles.Add(new RowStyle(SizeType.Absolute, 160)); // Step 2: Files
        mainTable.RowStyles.Add(new RowStyle(SizeType.Percent, 100));  // Step 3: Results & Open
        mainTable.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));  // Bottom status bar

        // --- STEP 1 ---
        var grp1 = new GroupBox { Text = "Bước 1: Chọn ổ USB (Nhận diện lạ/quen & Xác nhận chính sách cấp Windows)", Dock = DockStyle.Fill, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold), BackColor = Color.White };
        var bar1 = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 38, Padding = new Padding(4, 3, 4, 2) };
        bar1.Controls.Add(MakeBtn("↻ Quét lại USB", Color.FromArgb(51, 65, 85), () => RefreshUsbAndStatus()));
        bar1.Controls.Add(MakeBtn("✓ Duyệt nhập 1 lần (Xác minh 2 bước)", Color.FromArgb(22, 163, 74), () => QuickApproveOneTime()));
        _lblStep1Status = new Label { AutoSize = true, Padding = new Padding(10, 8, 0, 0), Font = new Font("Segoe UI", 9f, FontStyle.Regular), ForeColor = Color.DimGray };
        bar1.Controls.Add(_lblStep1Status);

        _dgvUsbDrives = new DataGridView
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            MultiSelect = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = Color.White,
            Font = new Font("Segoe UI", 9f)
        };
        _dgvUsbDrives.Columns.Add("Drive", "Ổ / Đường dẫn");
        _dgvUsbDrives.Columns.Add("Name", "Tên thiết bị USB");
        _dgvUsbDrives.Columns.Add("Id", "VID / PID / Serial");
        _dgvUsbDrives.Columns.Add("Trust", "Lạ / Quen");
        _dgvUsbDrives.Columns.Add("Decision", "Trạng thái App");
        _dgvUsbDrives.Columns.Add("Win", "Xác nhận Windows");
        _dgvUsbDrives.Columns.Add("Reason", "Ghi chú chính sách");
        _dgvUsbDrives.SelectionChanged += (_, _) => OnUsbSelectionChanged();

        grp1.Controls.Add(_dgvUsbDrives);
        grp1.Controls.Add(bar1);

        // --- STEP 2 ---
        var grp2 = new GroupBox { Text = "Bước 2: Chọn tệp cần nhập từ USB đã được duyệt (PNG, JPG, BMP, PDF, DOCX, XLSX, PPTX)", Dock = DockStyle.Fill, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold), BackColor = Color.White };
        var bar2 = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 38, Padding = new Padding(4, 3, 4, 2) };
        _btnPickFiles = MakeBtn("+ Chọn tệp từ ổ USB...", Color.FromArgb(37, 99, 235), () => PickFilesFromSelectedUsb());
        var btnClearFiles = MakeBtn("✕ Xóa danh sách chọn", Color.SlateGray, () => { _selectedSourceFiles.Clear(); _lstSelectedFiles.Items.Clear(); });
        _btnProcessFiles = MakeBtn("▶ Kiểm tra đa Engine & Tái tạo (Worker cô lập)", Color.FromArgb(22, 163, 74), async () => await ProcessSelectedFilesAsync());
        bar2.Controls.AddRange(new Control[] { _btnPickFiles, btnClearFiles, _btnProcessFiles });

        _lstSelectedFiles = new ListBox { Dock = DockStyle.Fill, Font = new Font("Consolas", 9f), BorderStyle = BorderStyle.FixedSingle };
        grp2.Controls.Add(_lstSelectedFiles);
        grp2.Controls.Add(bar2);

        // --- STEP 3 ---
        var grp3 = new GroupBox { Text = "Bước 3: Kết quả kiểm tra, tái tạo (CDR) và mở an toàn trong Windows Sandbox (WSB)", Dock = DockStyle.Fill, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold), BackColor = Color.White };
        var bar3 = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 44, Padding = new Padding(4, 6, 4, 4) };
        _btnOpenInWsb = MakeBtn("🛡 Mở 0 tệp trong Windows Sandbox (WSB)", Color.FromArgb(37, 99, 235), () => OpenEligibleFilesInWsb());
        _btnOpenInWsb.Enabled = false;
        _btnExportPdf = MakeBtn("📄 Xuất báo cáo PDF phiên này", Color.FromArgb(15, 118, 110), () => ExportCurrentSessionPdf());
        _btnExportPdf.Enabled = false;
        bar3.Controls.AddRange(new Control[] { _btnOpenInWsb, _btnExportPdf });

        _dgvResults = new DataGridView
        {
            Dock = DockStyle.Fill,
            AllowUserToAddRows = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = Color.White,
            Font = new Font("Segoe UI", 9f)
        };
        var chkCol = new DataGridViewCheckBoxColumn { Name = "SelectOpen", HeaderText = "Mở?", Width = 48, FillWeight = 22 };
        _dgvResults.Columns.Add(chkCol);
        _dgvResults.Columns.Add(new DataGridViewTextBoxColumn { Name = "FileName", HeaderText = "Tên tệp", ReadOnly = true, FillWeight = 90 });
        _dgvResults.Columns.Add(new DataGridViewTextBoxColumn { Name = "Format", HeaderText = "Định dạng", ReadOnly = true, FillWeight = 55 });
        _dgvResults.Columns.Add(new DataGridViewTextBoxColumn { Name = "Verdict", HeaderText = "Kết quả", ReadOnly = true, FillWeight = 75 });
        _dgvResults.Columns.Add(new DataGridViewTextBoxColumn { Name = "Engines", HeaderText = "Engine quét", ReadOnly = true, FillWeight = 110 });
        _dgvResults.Columns.Add(new DataGridViewTextBoxColumn { Name = "Cdr", HeaderText = "Tái tạo (CDR)", ReadOnly = true, FillWeight = 100 });
        _dgvResults.Columns.Add(new DataGridViewTextBoxColumn { Name = "Reason", HeaderText = "Lý do chi tiết", ReadOnly = true, FillWeight = 175 });
        _dgvResults.CurrentCellDirtyStateChanged += (_, _) =>
        {
            if (_dgvResults.IsCurrentCellDirty) _dgvResults.CommitEdit(DataGridViewDataErrorContexts.Commit);
        };
        _dgvResults.CellValueChanged += (_, _) => UpdateOpenButtonCount();

        grp3.Controls.Add(_dgvResults);
        grp3.Controls.Add(bar3);

        // Status Footer
        _lblProgress = new Label
        {
            Text = "Sẵn sàng. Mọi tệp từ USB được duyệt đều bắt buộc qua kiểm tra đa engine, tái tạo CDR và mở trong Windows Sandbox.",
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleLeft,
            ForeColor = Color.DarkSlateGray
        };

        mainTable.Controls.Add(grp1, 0, 0);
        mainTable.Controls.Add(grp2, 0, 1);
        mainTable.Controls.Add(grp3, 0, 2);
        mainTable.Controls.Add(_lblProgress, 0, 3);

        Controls.Add(mainTable);
        Controls.Add(_quarantineBanner);
        Controls.Add(header);
    }

    private void RefreshUsbAndStatus()
    {
        // SOC & Quarantine status
        _lblSocStatus.Text = _controller.IsSocConnected
            ? $"🟢 Đã kết nối Admin SOC ({_controller.Config.AdminServerUrl})  •  Máy: {_controller.Config.EndpointId}"
            : $"⚪ Admin SOC ngoại tuyến ({_controller.Config.AdminServerUrl})  •  Chế độ bảo vệ cục bộ đang bật";
        _lblSocStatus.ForeColor = _controller.IsSocConnected ? Color.LightGreen : Color.Khaki;

        bool quarantined = _controller.CurrentQuarantineState is QuarantineState.ActiveFirewall or QuarantineState.ActiveSimulated;
        _quarantineBanner.Visible = quarantined;
        if (quarantined)
        {
            string mode = _controller.CurrentQuarantineState == QuarantineState.ActiveFirewall ? "Windows Firewall thực tế" : "Chế độ mô phỏng an toàn";
            _lblQuarantineBanner.Text = $"🔒 MÁY ĐANG BỊ TẠM CHẶN KẾT NỐI MẠNG ({mode}) — Lý do: {_controller.QuarantineReason}";
        }

        string? prevHash = _selectedUsb?.Device.DeviceHash;
        _devices = _controller.ScanDevicesAndEvaluate(triggerAlertsForUnknown: true);

        _dgvUsbDrives.Rows.Clear();
        int reselectIdx = -1;
        for (int i = 0; i < _devices.Count; i++)
        {
            var (dev, eval) = _devices[i];
            int rowIdx = _dgvUsbDrives.Rows.Add(
                string.IsNullOrWhiteSpace(dev.PrimaryDrive) ? "(Chưa gắn ký tự)" : dev.PrimaryDrive,
                dev.FriendlyName,
                dev.DisplayId,
                eval.TrustState == DeviceTrustState.Remembered ? "Quen (Đã ghi nhớ)" : (eval.TrustState == DeviceTrustState.ApprovedOnce ? "Nhập 1 lần" : "USB Lạ"),
                eval.IntendedAction.ToString(),
                eval.WindowsVerifiedStatus.ToString(),
                eval.Reason);

            var row = _dgvUsbDrives.Rows[rowIdx];
            row.DefaultCellStyle.BackColor = eval.CanImportFiles
                ? Color.FromArgb(240, 253, 244)
                : Color.FromArgb(254, 242, 242);

            if (prevHash != null && dev.DeviceHash.Equals(prevHash, StringComparison.OrdinalIgnoreCase))
                reselectIdx = rowIdx;
        }

        if (_dgvUsbDrives.Rows.Count > 0)
        {
            int idx = reselectIdx >= 0 ? reselectIdx : 0;
            _dgvUsbDrives.Rows[idx].Selected = true;
            OnUsbSelectionChanged();
        }
        else
        {
            _selectedUsb = null;
            _btnPickFiles.Enabled = false;
            _btnProcessFiles.Enabled = false;
            _lblStep1Status.Text = "Chưa phát hiện ổ USB nào. Cắm USB thật hoặc bấm 'Gắn USB mẫu đã duyệt' / 'Mô phỏng cắm USB lạ'.";
        }
    }

    private void OnUsbSelectionChanged()
    {
        if (_dgvUsbDrives.SelectedRows.Count == 0)
        {
            _selectedUsb = null;
            _btnPickFiles.Enabled = false;
            _btnProcessFiles.Enabled = false;
            return;
        }

        int idx = _dgvUsbDrives.SelectedRows[0].Index;
        if (idx < 0 || idx >= _devices.Count) return;

        _selectedUsb = _devices[idx];
        var (dev, eval) = _selectedUsb.Value;

        _btnPickFiles.Enabled = eval.CanImportFiles;
        _btnProcessFiles.Enabled = eval.CanImportFiles;
        _lblStep1Status.Text = eval.CanImportFiles
            ? $"✅ USB '{dev.FriendlyName}' được phép chọn tệp. Lưu ý: mọi tệp vẫn phải qua kiểm tra và tái tạo trước khi mở."
            : $"⛔ USB '{dev.FriendlyName}' bị chặn ({eval.IntendedAction}): {eval.Reason}";
        _lblStep1Status.ForeColor = eval.CanImportFiles ? Color.ForestGreen : Color.Firebrick;
    }

    private void QuickApproveOneTime()
    {
        if (_selectedUsb == null) { MessageBox.Show("Hãy chọn một USB ở Bước 1."); return; }
        var dev = _selectedUsb.Value.Device;
        using var dlg = new TwoStepAuthDialog(_controller, "ApproveOnce", dev.DeviceHash, $"Duyệt nhập 1 lần cho '{dev.FriendlyName}'");
        if (dlg.ShowDialog(this) == DialogResult.OK && dlg.IssuedProof != null)
        {
            _controller.PolicyEngine.GrantSessionApproval(dev.DeviceHash);
            _controller.AuditStore.AppendAuditEvent("DEVICE_APPROVED_ONCE", dlg.IssuedProof.ApproverIdentity, dev.DeviceHash, new { dev.FriendlyName, dlg.IssuedProof.WindowsHelloStatus });
            RefreshUsbAndStatus();
        }
    }

    private void PickFilesFromSelectedUsb()
    {
        if (_selectedUsb == null || !_selectedUsb.Value.Eval.CanImportFiles)
        {
            MessageBox.Show("Chỉ được chọn tệp từ ổ USB đã được duyệt (Allow).", "Bị chặn", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        string initialDir = _selectedUsb.Value.Device.PrimaryDrive;
        if (string.IsNullOrWhiteSpace(initialDir) || !Directory.Exists(initialDir))
            initialDir = Environment.GetFolderPath(Environment.SpecialFolder.Desktop);

        using var ofd = new OpenFileDialog
        {
            Title = $"Chọn tệp từ {_selectedUsb.Value.Device.FriendlyName}",
            InitialDirectory = initialDir,
            Multiselect = true,
            Filter = "Tệp hỗ trợ & kiểm thử (*.*)|*.*|Ảnh/PDF/Office|*.png;*.jpg;*.jpeg;*.bmp;*.pdf;*.docx;*.xlsx;*.pptx"
        };

        if (ofd.ShowDialog(this) != DialogResult.OK) return;

        foreach (var path in ofd.FileNames)
        {
            if (!_selectedSourceFiles.Contains(path, StringComparer.OrdinalIgnoreCase))
            {
                _selectedSourceFiles.Add(path);
                _lstSelectedFiles.Items.Add($"{Path.GetFileName(path)}  ({new FileInfo(path).Length:N0} bytes)  —  {path}");
            }
        }
    }

    private async Task ProcessSelectedFilesAsync()
    {
        if (_selectedUsb == null || !_selectedUsb.Value.Eval.CanImportFiles)
        {
            MessageBox.Show("Thiết bị USB hiện không được phép nhập tệp.", "Từ chối", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        if (_selectedSourceFiles.Count == 0)
        {
            MessageBox.Show("Hãy chọn ít nhất 1 tệp ở Bước 2.", "Chưa chọn tệp", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        var (dev, eval) = _selectedUsb.Value;
        string sessionId = "SES-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N")[..4].ToUpperInvariant();
        string sessionOutputDir = Path.Combine(_controller.SessionsRootDir, sessionId, "Outputs");
        Directory.CreateDirectory(sessionOutputDir);

        _btnProcessFiles.Enabled = false;
        _lblProgress.Text = $"⏳ Đang chạy tiến trình Worker cô lập (Job Object + Timeout {_controller.Config.WorkerTimeoutSeconds}s) cho {_selectedSourceFiles.Count} tệp...";
        _lblProgress.ForeColor = Color.DarkBlue;

        var jobReq = new WorkerJobRequest
        {
            SessionId = sessionId,
            SourceFiles = _selectedSourceFiles.ToList(),
            SessionOutputDir = sessionOutputDir,
            MaxFileSizeBytes = _controller.Config.MaxFileSizeBytes,
            MaxPdfPages = _controller.Config.MaxPdfPages,
            MaxImageDimension = _controller.Config.MaxImageDimension,
            EnableDefender = _controller.Config.EnableDefender,
            EnableVirusTotal = _controller.Config.EnableVirusTotal,
            VirusTotalApiKey = _controller.Config.VirusTotalApiKey,
            TimeoutSeconds = _controller.Config.WorkerTimeoutSeconds
        };

        var resp = await _controller.WorkerRunner.RunJobAsync(jobReq);
        _btnProcessFiles.Enabled = true;

        if (!resp.Success)
        {
            _lblProgress.Text = $"❌ Worker xử lý thất bại: {resp.ErrorMessage}";
            _lblProgress.ForeColor = Color.Firebrick;
            MessageBox.Show(resp.ErrorMessage, "Lỗi Worker cô lập", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        _currentResults = resp.Results;
        _dgvResults.Rows.Clear();

        foreach (var r in _currentResults)
        {
            bool canOpen = r.Verdict == FileProcessVerdict.CanOpen;
            string engStr = string.Join(" | ", r.EngineResults.Select(e => $"{e.EngineName}:{e.Verdict}"));
            string cdrStr = r.CdrResult != null && r.CdrResult.Success
                ? $"OK ({r.CdrResult.Format})"
                : (r.CdrResult?.ErrorMessage ?? "Bị chặn trước CDR");

            int rowIdx = _dgvResults.Rows.Add(canOpen, r.FileName, r.DetectedFormat, r.VerdictVietnamese, engStr, cdrStr, r.Reason);
            var row = _dgvResults.Rows[rowIdx];
            row.Cells["SelectOpen"].ReadOnly = !canOpen;
            row.DefaultCellStyle.BackColor = canOpen ? Color.FromArgb(240, 253, 244) : Color.FromArgb(254, 242, 242);
            row.Cells["Verdict"].Style.ForeColor = canOpen ? Color.ForestGreen : Color.Firebrick;
            row.Cells["Verdict"].Style.Font = new Font("Segoe UI", 9f, FontStyle.Bold);
        }

        _lastSession = new ImportSessionRecord
        {
            SessionId = sessionId,
            StartedUtc = DateTime.UtcNow,
            DeviceHash = dev.DeviceHash,
            DeviceName = dev.FriendlyName,
            IsKnownDevice = eval.TrustState == DeviceTrustState.Remembered,
            PolicyDecision = eval.IntendedAction.ToString(),
            WindowsVerifiedStatus = eval.WindowsVerifiedStatus.ToString(),
            OutputDirectory = sessionOutputDir,
            SandboxLaunched = false,
            Files = _currentResults
        };

        _controller.AuditStore.SaveSession(_lastSession);
        _controller.AuditStore.AppendAuditEvent("IMPORT_SESSION_PROCESSED", Environment.UserName, dev.DeviceHash, new
        {
            sessionId,
            totalFiles = _currentResults.Count,
            canOpenCount = _currentResults.Count(f => f.Verdict == FileProcessVerdict.CanOpen),
            blockedCount = _currentResults.Count(f => f.Verdict == FileProcessVerdict.CannotOpen),
            workerPid = resp.WorkerPid,
            durationMs = resp.DurationMs
        });

        _btnExportPdf.Enabled = true;
        UpdateOpenButtonCount();

        int okCount = _currentResults.Count(f => f.Verdict == FileProcessVerdict.CanOpen);
        _lblProgress.Text = $"✔ Hoàn tất kiểm tra {resp.Results.Count} tệp trong {resp.DurationMs}ms (Worker PID {resp.WorkerPid}): {okCount} Có thể mở, {resp.Results.Count - okCount} Không thể mở.";
        _lblProgress.ForeColor = Color.ForestGreen;
    }

    private void UpdateOpenButtonCount()
    {
        int selectedEligible = GetSelectedEligibleFiles().Count;
        _btnOpenInWsb.Text = $"🛡 Mở {selectedEligible} tệp trong Windows Sandbox (WSB)";
        _btnOpenInWsb.Enabled = selectedEligible > 0;
    }

    private List<FileProcessResult> GetSelectedEligibleFiles()
    {
        var list = new List<FileProcessResult>();
        for (int i = 0; i < _dgvResults.Rows.Count && i < _currentResults.Count; i++)
        {
            bool isChecked = Convert.ToBoolean(_dgvResults.Rows[i].Cells["SelectOpen"].Value ?? false);
            if (isChecked && _currentResults[i].Verdict == FileProcessVerdict.CanOpen)
                list.Add(_currentResults[i]);
        }
        return list;
    }

    private void OpenEligibleFilesInWsb()
    {
        if (_lastSession == null) return;
        var selectedEligible = GetSelectedEligibleFiles();
        var res = _controller.SandboxService.PrepareAndLaunch(_lastSession.OutputDirectory, selectedEligible);

        _lastSession.SandboxLaunched = res.Success;
        _controller.AuditStore.SaveSession(_lastSession);
        _controller.AuditStore.AppendAuditEvent("WSB_LAUNCH_ATTEMPT", Environment.UserName, _lastSession.DeviceHash, new
        {
            _lastSession.SessionId,
            res.Success,
            res.FileCountShared,
            res.WsbConfigPath,
            res.Message
        });

        MessageBox.Show(res.Message, res.Success ? "Windows Sandbox (WSB)" : "Dừng bước mở — Lỗi WSB",
            MessageBoxButtons.OK, res.Success ? MessageBoxIcon.Information : MessageBoxIcon.Error);
    }

    private void ExportCurrentSessionPdf()
    {
        if (_lastSession == null) return;
        using var sfd = new SaveFileDialog
        {
            FileName = $"BaoCao_{_lastSession.SessionId}.pdf",
            Filter = "PDF Report (*.pdf)|*.pdf"
        };
        if (sfd.ShowDialog(this) != DialogResult.OK) return;

        var integrity = _controller.AuditStore.VerifyAuditIntegrity();
        SessionPdfReportGenerator.GenerateSessionReportPdf(_lastSession, _controller.Config, integrity, sfd.FileName);
        MessageBox.Show($"Đã xuất báo cáo PDF phiên {_lastSession.SessionId} tại:\n{sfd.FileName}", "Xuất báo cáo PDF", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void OpenAdminConsole()
    {
        using var authDlg = new TwoStepAuthDialog(_controller, "OpenAdminConsole", "LOCAL_POLICY", "Mở cửa sổ Quản lý USB, Chính sách Windows & Lịch sử");
        if (authDlg.ShowDialog(this) == DialogResult.OK && authDlg.IssuedProof != null)
        {
            using var adminForm = new AdminManagementForm(_controller, authDlg.IssuedProof);
            adminForm.ShowDialog(this);
            RefreshUsbAndStatus();
        }
    }

    private void MountDemoApprovedUsb()
    {
        string sampleDir = ResolveSampleFolder();
        var dev = _controller.MountSimulatedApprovedSampleUsb(sampleDir);
        RefreshUsbAndStatus();
        MessageBox.Show(
            $"Đã gắn USB mẫu đã duyệt '{dev.FriendlyName}' trỏ tới thư mục kiểm thử:\n{sampleDir}\n\nBạn có thể bấm 'Chọn tệp từ ổ USB' ở Bước 2 để kiểm thử PNG chứa metadata, tệp văn bản giả đuôi .png, PDF, DOCX, XLSX, PPTX!",
            "Gắn USB mẫu Demo",
            MessageBoxButtons.OK,
            MessageBoxIcon.Information);
    }

    private async Task ResetLocalDemoAsync()
    {
        var choice = MessageBox.Show(
            "Bạn muốn reset toàn bộ dữ liệu demo không?\n\n" +
            "• Chọn [Yes]: Xóa sạch cả dữ liệu trên Máy Nội Bộ (USB mô phỏng, phiên kiểm tra, lịch sử SQLite, trạng thái chặn mạng) VÀ dữ liệu trên Admin SOC Server.\n" +
            "• Chọn [No]: Chỉ xóa dữ liệu demo trên Máy Nội Bộ này.\n" +
            "• Chọn [Cancel]: Hủy bỏ.\n\n" +
            "(Mật khẩu quản trị ứng dụng và Baseline chống tự khóa được giữ nguyên.)",
            "Reset Dữ Liệu Demo",
            MessageBoxButtons.YesNoCancel,
            MessageBoxIcon.Question);

        if (choice == DialogResult.Cancel) return;

        bool alsoResetSoc = choice == DialogResult.Yes;
        await _controller.ResetDemoDataAsync(clearRememberedDevices: true, alsoResetSocServer: alsoResetSoc);

        _selectedSourceFiles.Clear();
        _lstSelectedFiles.Items.Clear();
        _currentResults.Clear();
        _dgvResults.Rows.Clear();
        _lastSession = null;
        _btnExportPdf.Enabled = false;
        UpdateOpenButtonCount();
        RefreshUsbAndStatus();
    }

    private static string ResolveSampleFolder()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 6 && dir != null; i++)
        {
            var cand = Path.Combine(dir.FullName, "samples");
            if (Directory.Exists(cand)) return cand;
            dir = dir.Parent;
        }
        var fallback = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "UsbSafeImport", "SampleUsb");
        Directory.CreateDirectory(fallback);
        return fallback;
    }

    private void SafeUiInvoke(Action act)
    {
        if (IsDisposed || !IsHandleCreated) return;
        if (InvokeRequired) BeginInvoke(act);
        else act();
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
