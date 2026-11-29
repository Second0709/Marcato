using System;
using System.IO;

namespace CallCenter.Shell
{
    /// <summary>Registro de errores a archivo diario en %LOCALAPPDATA%\CallCenter\logs.</summary>
    internal static class Logger
    {
        private static readonly object Gate = new object();
        private static string _dir;

        public static string LogDirectory { get { return _dir; } }

        public static void Init()
        {
            try
            {
                _dir = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "CallCenter", "logs");
                Directory.CreateDirectory(_dir);
                Cleanup(7);
            }
            catch (Exception)
            {
                _dir = null;
            }
        }

        public static void Info(string message) { Write("INFO", message); }
        public static void Warn(string message) { Write("WARN", message); }
        public static void Error(string message, Exception ex = null)
        {
            Write("ERROR", ex == null ? message : message + " | " + ex);
        }

        private static void Write(string level, string message)
        {
            if (_dir == null) return;
            try
            {
                string file = Path.Combine(_dir, "shell-" + DateTime.Now.ToString("yyyyMMdd") + ".log");
                string line = DateTime.Now.ToString("o") + " [" + level + "] " + message + Environment.NewLine;
                lock (Gate) { File.AppendAllText(file, line); }
            }
            catch (Exception)
            {
                // El registro nunca debe tumbar la aplicación.
            }
        }

        private static void Cleanup(int keepDays)
        {
            foreach (string f in Directory.GetFiles(_dir, "shell-*.log"))
            {
                if (File.GetLastWriteTime(f) < DateTime.Now.AddDays(-keepDays))
                {
                    try { File.Delete(f); } catch (Exception) { }
                }
            }
        }
    }
}
