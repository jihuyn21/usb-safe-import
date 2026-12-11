using System;
using System.Drawing;
using System.Windows.Forms;
using UsbSafeImport.App.Services;
using UsbSafeImport.Contracts;
using UsbSafeImport.Core.Auth;

namespace UsbSafeImport.App.Forms;

/// <summary>
/// Two-Step Verification dialog binding Windows Hello / PIN + Salted App Password
/// to a specific operation, target device, and approver identity (with lockout & Windows Admin recovery).
/// </summary>
public sealed class TwoStepAuthDialog : Form
{
    private readonly EndpointController _controller;
    private readonly string _operation;
    private readonly string _targetDeviceId;

    private readonly Label _lblHelloStatus;
    private readonly Button _btnVerifyHello;
    private readonly CheckBox _chkFallbackNoHello;
    private readonly TextBox _txtPassword;
    private readonly Label _lblFeedback;
    private readonly Button _btnConfirm;

    private bool _helloVerified;
    private string _helloStatusCode = "NotAttempted";

    public TwoStepProof? IssuedProof { get; private set; }

    public TwoStepAuthDialog(EndpointController controller, string operation, string targetDeviceId, string operationDescription)
    {
        _controller = controller;
        _operation = operation;
        _targetDeviceId = targetDeviceId;

        Text = "Xác minh hai bước — Quyền quản trị USB Safe Import";
        Size = new Size(520, 420);
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        BackColor = Color.White;
        Font = new Font("Segoe UI", 9.5f);

        var headerPanel = new Panel { Dock = DockStyle.Top, Height = 72, BackColor = Color.FromArgb(15, 35, 66), Padding = new Padding(16, 10, 16, 10) };
        headerPanel.Controls.Add(new Label
        {
            Text = "XÁC MINH HAI BƯỚC (WINDOWS HELLO / PIN + MẬT KHẨU APP)",
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
            AutoSize = true,
            Location = new Point(16, 12)
        });
        headerPanel.Controls.Add(new Label
        {
            Text = $"Thao tác: {operationDescription}  |  Đích: {targetDeviceId}",
            ForeColor = Color.LightSteelBlue,
            AutoSize = true,
            Location = new Point(16, 40)
        });

        var grpStep1 = new GroupBox
        {
            Text = "Bước 1: Xác minh danh tính Windows Hello / PIN",
            Location = new Point(18, 86),
            Size = new Size(468, 108)
        };
        _btnVerifyHello = new Button
        {
            Text = "🔐 Gọi xác minh Windows Hello / PIN",
            Location = new Point(14, 26),
            Size = new Size(250, 32),
            BackColor = Color.FromArgb(37, 99, 235),
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat
        };
        _btnVerifyHello.Click += async (_, _) => await RunHelloAsync();

        _lblHelloStatus = new Label
        {
            Text = "Chưa xác minh bước 1.",
            Location = new Point(276, 32),
            Size = new Size(182, 36),
            ForeColor = Color.DimGray
        };

        _chkFallbackNoHello = new CheckBox
        {
            Text = "Máy thử không có Windows Hello (ghi nhận rõ trong nhật ký kiểm toán)",
            Location = new Point(14, 68),
            Size = new Size(440, 26),
            ForeColor = Color.DarkSlateGray
        };
        grpStep1.Controls.AddRange(new Control[] { _btnVerifyHello, _lblHelloStatus, _chkFallbackNoHello });

        var grpStep2 = new GroupBox
        {
            Text = "Bước 2: Mật khẩu quản trị ứng dụng (mặc định lần đầu: Admin@123456)",
            Location = new Point(18, 204),
            Size = new Size(468, 92)
        };
        _txtPassword = new TextBox
        {
            Location = new Point(14, 30),
            Size = new Size(310, 28),
            UseSystemPasswordChar = true
        };
        var btnRecover = new Button
        {
            Text = "Khôi phục (Admin)",
            Location = new Point(332, 28),
            Size = new Size(124, 30)
        };
        btnRecover.Click += (_, _) => HandleAdminRecovery();
        grpStep2.Controls.AddRange(new Control[] { _txtPassword, btnRecover });

        _lblFeedback = new Label
        {
            Location = new Point(18, 304),
            Size = new Size(468, 34),
            ForeColor = Color.Firebrick
        };

        _btnConfirm = new Button
        {
            Text = "Xác nhận & Tiếp tục",
            Location = new Point(268, 342),
            Size = new Size(134, 34),
            BackColor = Color.FromArgb(22, 163, 74),
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat
        };
        _btnConfirm.Click += (_, _) => ConfirmAndIssueProof();

        var btnCancel = new Button
        {
            Text = "Hủy",
            Location = new Point(408, 342),
            Size = new Size(78, 34),
            DialogResult = DialogResult.Cancel
        };

        Controls.AddRange(new Control[] { headerPanel, grpStep1, grpStep2, _lblFeedback, _btnConfirm, btnCancel });
        AcceptButton = _btnConfirm;
        CancelButton = btnCancel;
    }

    private async Task RunHelloAsync()
    {
        _btnVerifyHello.Enabled = false;
        _lblHelloStatus.Text = "Đang gọi Windows Hello...";
        var res = await _controller.WindowsHello.RequestVerificationAsync(
            $"USB Safe Import yêu cầu xác minh thao tác '{_operation}' trên '{_targetDeviceId}'.");
        _helloVerified = res.Verified;
        _helloStatusCode = res.StatusCode;
        _lblHelloStatus.Text = res.Message;
        _lblHelloStatus.ForeColor = res.Verified ? Color.ForestGreen : Color.DarkOrange;
        _btnVerifyHello.Enabled = true;

        _controller.AuditStore.AppendAuditEvent("AUTH_HELLO_ATTEMPT", Environment.UserName, _targetDeviceId, new
        {
            _operation,
            res.Verified,
            res.StatusCode,
            res.Message
        });
    }

    private void ConfirmAndIssueProof()
    {
        if (!_helloVerified && !_chkFallbackNoHello.Checked)
        {
            _lblFeedback.Text = "Vui lòng hoàn tất Bước 1 (Windows Hello / PIN) hoặc đánh dấu chế độ máy thử không có Hello.";
            return;
        }

        var cred = _controller.AuditStore.GetAppPasswordCredential();
        if (cred == null)
        {
            _lblFeedback.Text = "Chưa có mật khẩu ứng dụng trong cơ sở dữ liệu.";
            return;
        }

        var verify = _controller.PasswordService.VerifyPassword(cred, _txtPassword.Text);
        _controller.AuditStore.SaveAppPasswordCredential(cred);

        _controller.AuditStore.AppendAuditEvent("AUTH_PASSWORD_ATTEMPT", Environment.UserName, _targetDeviceId, new
        {
            _operation,
            verify.Success,
            verify.IsLockedOut,
            verify.RemainingAttempts
        });

        if (!verify.Success)
        {
            _lblFeedback.Text = verify.Message;
            return;
        }

        IssuedProof = _controller.ChallengeBroker.IssueProof(
            operation: _operation,
            targetDeviceId: _targetDeviceId,
            approverIdentity: $"{Environment.UserDomainName}\\{Environment.UserName}",
            windowsHelloVerified: _helloVerified,
            windowsHelloStatus: _helloVerified ? "Verified" : $"FallbackNoHello({_helloStatusCode})",
            appPasswordVerified: true);

        DialogResult = DialogResult.OK;
        Close();
    }

    private void HandleAdminRecovery()
    {
        if (!AppPasswordService.IsCurrentProcessAdministrator())
        {
            MessageBox.Show(
                "Đường khôi phục yêu cầu tiến trình đang chạy với quyền Quản trị viên Windows (Run as Administrator).\nHãy khởi chạy lại ứng dụng bằng Run as Administrator để đặt lại mật khẩu và mở khóa.",
                "Yêu cầu quyền Quản trị viên Windows",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return;
        }

        var cred = _controller.AuditStore.GetAppPasswordCredential();
        if (cred != null && _controller.PasswordService.RecoverByWindowsAdmin(cred, "Admin@123456", overrideIsAdmin: true))
        {
            _controller.AuditStore.SaveAppPasswordCredential(cred);
            _controller.AuditStore.AppendAuditEvent("AUTH_ADMIN_RECOVERY", Environment.UserName, "", new { note = "Khôi phục mật khẩu qua quyền Quản trị viên Windows." });
            MessageBox.Show("Đã mở khóa và đặt lại mật khẩu ứng dụng về 'Admin@123456'. Vui lòng đổi mật khẩu mới ngay trong tab Cấu hình.", "Khôi phục thành công", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
    }
}
