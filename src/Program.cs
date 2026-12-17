using System;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using CheckpointBlocker.UI;

[assembly: AssemblyTitle("Заслон")]
[assembly: AssemblyProduct("Заслон")]
[assembly: AssemblyDescription("Блокировка адресов в Check Point")]

namespace CheckpointBlocker
{
    internal static class Program
    {
        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [STAThread]
        private static void Main()
        {
            try
            {
                SetProcessDPIAware();
            }
            catch
            {
                // Ignore if unavailable on older Windows versions
            }

            // Ensure TLS 1.2 is enabled for Check Point Management API HTTPS calls
            ServicePointManager.SecurityProtocol =
                SecurityProtocolType.Tls12 |
                SecurityProtocolType.Tls11 |
                SecurityProtocolType.Tls;

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }
    }
}
