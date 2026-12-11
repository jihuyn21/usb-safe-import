using System;
using System.Windows.Forms;

namespace UsbSafeImport.AdminConsole;

internal static class Program
{
    [STAThread]
    static void Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        Application.Run(new AdminConsoleForm(args));
    }
}
