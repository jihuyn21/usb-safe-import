using System;
using System.Windows.Forms;
using UsbSafeImport.App.Forms;
using UsbSafeImport.App.Services;

namespace UsbSafeImport.App;

internal static class Program
{
    [STAThread]
    static void Main()
    {
        ApplicationConfiguration.Initialize();
        using var controller = new EndpointController();
        Application.Run(new MainForm(controller));
    }
}
