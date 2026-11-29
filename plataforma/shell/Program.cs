using System;
using System.Threading;
using System.Windows.Forms;

namespace CallCenter.Shell
{
    internal static class Program
    {
        private const string MutexName = "Local\\CallCenter.Shell.SingleInstance";
        private const string ActivateName = "Local\\CallCenter.Shell.Activate";

        [STAThread]
        private static void Main()
        {
            bool createdNew;
            using (var mutex = new Mutex(true, MutexName, out createdNew))
            {
                var activate = new EventWaitHandle(false, EventResetMode.AutoReset, ActivateName);

                // Instancia única: la segunda copia avisa a la primera y termina.
                if (!createdNew)
                {
                    activate.Set();
                    return;
                }

                Logger.Init();
                Logger.Info("Inicio del shell.");

                Application.ThreadException += (s, e) => Logger.Error("Excepción no controlada (UI)", e.Exception);
                AppDomain.CurrentDomain.UnhandledException += (s, e) =>
                    Logger.Error("Excepción no controlada (dominio)", e.ExceptionObject as Exception);

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);

                var form = new MainForm(AppConfig.Load());
                form.Shown += (s, e) => form.StartActivationListener(activate);
                Application.Run(form);

                Logger.Info("Fin del shell.");
            }
        }
    }
}
