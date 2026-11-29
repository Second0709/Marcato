using System;
using System.IO;
using System.Text.Json;

namespace CallCenter.Shell
{
    internal sealed class AppConfig
    {
        public string StartUrl { get; set; } = "";
        public string[] AllowedOrigins { get; set; } = new string[0];
        public bool CloseToTray { get; set; } = true;
        public bool KeepAliveFlags { get; set; } = true;
        public string ExtraBrowserArguments { get; set; } = "";
        public string UserDataFolder { get; set; } = "";
        public bool EnableDevTools { get; set; } = true;

        public static AppConfig Load()
        {
            string path = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
            try
            {
                if (!File.Exists(path))
                {
                    Logger.Warn("No se encontró appsettings.json; se usan los valores por defecto.");
                    return new AppConfig();
                }
                var options = new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true,
                    ReadCommentHandling = JsonCommentHandling.Skip,
                    AllowTrailingCommas = true
                };
                AppConfig cfg = JsonSerializer.Deserialize<AppConfig>(File.ReadAllText(path), options);
                return cfg ?? new AppConfig();
            }
            catch (Exception ex)
            {
                Logger.Error("No se pudo leer appsettings.json; se usan los valores por defecto.", ex);
                return new AppConfig();
            }
        }
    }
}
