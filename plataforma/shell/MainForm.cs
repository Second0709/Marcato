using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace CallCenter.Shell
{
    /// <summary>
    /// Ventana única que contiene el WebView2. No contiene lógica de negocio:
    /// solo ciclo de vida de la ventana, bandeja, permisos y el aviso "en llamada".
    /// </summary>
    internal sealed class MainForm : Form
    {
        private const string VirtualHost = "appassets.local";

        private readonly AppConfig _cfg;
        private readonly WebView2 _web = new WebView2();
        private readonly NotifyIcon _tray = new NotifyIcon();
        private readonly HashSet<string> _allowedOrigins =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        private bool _inCall;
        private bool _exiting;

        public MainForm(AppConfig cfg)
        {
            _cfg = cfg;

            Text = "[Nombre del producto]";
            ClientSize = new Size(1280, 800);
            MinimumSize = new Size(1000, 700);
            StartPosition = FormStartPosition.CenterScreen;

            _web.Dock = DockStyle.Fill;
            Controls.Add(_web);

            BuildTray();

            Load += async (s, e) => await InitWebAsync();
            FormClosing += OnFormClosing;
            FormClosed += (s, e) => _tray.Dispose();
            VisibleChanged += (s, e) => ApplyMemoryLevel();
        }

        // ---------- Ciclo de vida ----------

        public void StartActivationListener(EventWaitHandle activate)
        {
            var t = new Thread(() =>
            {
                while (true)
                {
                    activate.WaitOne();
                    try
                    {
                        if (!IsDisposed && IsHandleCreated)
                            BeginInvoke(new Action(ShowFromTray));
                    }
                    catch (Exception) { }
                }
            });
            t.IsBackground = true;
            t.Name = "activation-listener";
            t.Start();
        }

        public void ShowFromTray()
        {
            Show();
            if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
            Activate();
        }

        private void OnFormClosing(object sender, FormClosingEventArgs e)
        {
            if (_exiting || e.CloseReason == CloseReason.WindowsShutDown) return;

            // Cerrar la ventana no cierra la aplicación. Con una llamada en curso se
            // minimiza (en vez de ocultar) para no arriesgar el audio.
            e.Cancel = true;
            if (_cfg.CloseToTray && !_inCall) Hide();
            else WindowState = FormWindowState.Minimized;
        }

        private void ExitApp()
        {
            if (_inCall)
            {
                DialogResult r = MessageBox.Show(this,
                    "Hay una llamada en curso. ¿Salir de todos modos?",
                    Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                if (r != DialogResult.Yes) return;
            }
            _exiting = true;
            _tray.Visible = false;
            Close();
        }

        private void BuildTray()
        {
            var menu = new ContextMenuStrip();
            menu.Items.Add("Abrir", null, (s, e) => ShowFromTray());
            menu.Items.Add("Salir", null, (s, e) => ExitApp());

            _tray.Icon = SystemIcons.Application; // Reemplazar por el icono del producto.
            _tray.Text = "[Nombre del producto]";
            _tray.ContextMenuStrip = menu;
            _tray.DoubleClick += (s, e) => ShowFromTray();
            _tray.Visible = true;
        }

        // ---------- WebView2 ----------

        private string BuildBrowserArguments()
        {
            var args = new List<string>();
            if (_cfg.KeepAliveFlags)
            {
                args.Add("--disable-background-timer-throttling");
                args.Add("--disable-renderer-backgrounding");
                args.Add("--disable-backgrounding-occluded-windows");
            }
            // El audio remoto debe poder sonar sin un gesto previo del usuario.
            args.Add("--autoplay-policy=no-user-gesture-required");
            if (!string.IsNullOrWhiteSpace(_cfg.ExtraBrowserArguments))
                args.Add(_cfg.ExtraBrowserArguments.Trim());
            return string.Join(" ", args);
        }

        private async Task InitWebAsync()
        {
            try
            {
                string userData = string.IsNullOrWhiteSpace(_cfg.UserDataFolder)
                    ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                        "CallCenter", "webview2")
                    : _cfg.UserDataFolder;

                var options = new CoreWebView2EnvironmentOptions(additionalBrowserArguments: BuildBrowserArguments());
                CoreWebView2Environment env =
                    await CoreWebView2Environment.CreateAsync(null, userData, options);
                await _web.EnsureCoreWebView2Async(env);
                Logger.Info("WebView2 listo. Versión del motor: " + env.BrowserVersionString);
            }
            catch (WebView2RuntimeNotFoundException ex)
            {
                Logger.Error("No está instalado el runtime de WebView2.", ex);
                MessageBox.Show(this,
                    "Falta el componente WebView2 de Microsoft. Instálalo desde " +
                    "https://developer.microsoft.com/microsoft-edge/webview2/ y vuelve a abrir la aplicación.",
                    Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            catch (Exception ex)
            {
                Logger.Error("Fallo al iniciar WebView2.", ex);
                MessageBox.Show(this, "No se pudo iniciar el motor web. Revisa el registro en " +
                    Logger.LogDirectory, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            CoreWebView2 core = _web.CoreWebView2;

            CoreWebView2Settings s = core.Settings;
            s.AreDefaultContextMenusEnabled = false;
            s.IsZoomControlEnabled = false;
            s.IsStatusBarEnabled = false;
            s.AreDevToolsEnabled = _cfg.EnableDevTools;
            s.AreBrowserAcceleratorKeysEnabled = _cfg.EnableDevTools;

            core.PermissionRequested += OnPermissionRequested;
            core.NavigationStarting += OnNavigationStarting;
            core.NewWindowRequested += (o, e) =>
            {
                e.Handled = true; // Sin ventanas emergentes.
                Logger.Warn("Ventana emergente bloqueada: " + e.Uri);
            };
            core.ProcessFailed += OnProcessFailed;
            core.NavigationCompleted += (o, e) =>
            {
                if (!e.IsSuccess) Logger.Error("Navegación fallida: " + e.WebErrorStatus);
            };
            core.WebMessageReceived += OnWebMessage;

            string target = ResolveStartUrl(core);
            Logger.Info("Navegando a " + target);
            core.Navigate(target);
        }

        private string ResolveStartUrl(CoreWebView2 core)
        {
            if (string.IsNullOrWhiteSpace(_cfg.StartUrl))
            {
                string folder = Path.Combine(AppContext.BaseDirectory, "web-test");
                core.SetVirtualHostNameToFolderMapping(VirtualHost, folder,
                    CoreWebView2HostResourceAccessKind.Allow);
                _allowedOrigins.Add("https://" + VirtualHost);
                return "https://" + VirtualHost + "/index.html";
            }

            Uri uri = new Uri(_cfg.StartUrl);
            _allowedOrigins.Add(uri.GetLeftPart(UriPartial.Authority));
            foreach (string o in _cfg.AllowedOrigins)
                if (!string.IsNullOrWhiteSpace(o)) _allowedOrigins.Add(o.TrimEnd('/'));
            return _cfg.StartUrl;
        }

        private bool IsAllowed(string uriText)
        {
            try
            {
                string origin = new Uri(uriText).GetLeftPart(UriPartial.Authority);
                return _allowedOrigins.Contains(origin);
            }
            catch (Exception)
            {
                return false;
            }
        }

        private void OnNavigationStarting(object sender, CoreWebView2NavigationStartingEventArgs e)
        {
            if (!IsAllowed(e.Uri))
            {
                e.Cancel = true;
                Logger.Warn("Navegación bloqueada: " + e.Uri);
            }
        }

        private void OnPermissionRequested(object sender, CoreWebView2PermissionRequestedEventArgs e)
        {
            // Solo el micrófono, y solo para orígenes permitidos.
            bool allow = e.PermissionKind == CoreWebView2PermissionKind.Microphone && IsAllowed(e.Uri);
            e.State = allow ? CoreWebView2PermissionState.Allow : CoreWebView2PermissionState.Deny;
            Logger.Info("Permiso " + e.PermissionKind + " para " + e.Uri + ": " + (allow ? "concedido" : "denegado"));
        }

        private void OnProcessFailed(object sender, CoreWebView2ProcessFailedEventArgs e)
        {
            Logger.Error("Proceso del motor web falló: " + e.ProcessFailedKind + " (" + e.Reason + ")");
            switch (e.ProcessFailedKind)
            {
                case CoreWebView2ProcessFailedKind.RenderProcessExited:
                case CoreWebView2ProcessFailedKind.RenderProcessUnresponsive:
                    BeginInvoke(new Action(() => _web.CoreWebView2.Reload()));
                    break;
                case CoreWebView2ProcessFailedKind.BrowserProcessExited:
                    // Pendiente: reiniciar el motor sin cerrar el shell. Por ahora solo se informa.
                    BeginInvoke(new Action(() => MessageBox.Show(this,
                        "El motor web se cerró. Cierra y vuelve a abrir la aplicación.",
                        Text, MessageBoxButtons.OK, MessageBoxIcon.Warning)));
                    break;
            }
        }

        // Mensajes de la página al shell. Hoy solo: {"type":"call.state","inCall":true|false}
        private void OnWebMessage(object sender, CoreWebView2WebMessageReceivedEventArgs e)
        {
            if (!IsAllowed(e.Source)) return;
            try
            {
                using (JsonDocument doc = JsonDocument.Parse(e.WebMessageAsJson))
                {
                    JsonElement root = doc.RootElement;
                    JsonElement type;
                    if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("type", out type)) return;

                    if (type.GetString() == "call.state")
                    {
                        JsonElement inCall;
                        bool value = root.TryGetProperty("inCall", out inCall) && inCall.ValueKind == JsonValueKind.True;
                        SetInCall(value);
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Error("Mensaje web inválido", ex);
            }
        }

        private void SetInCall(bool value)
        {
            if (_inCall == value) return;
            _inCall = value;
            Logger.Info("Estado de llamada: " + (value ? "en llamada" : "sin llamada"));
            ApplyMemoryLevel();
        }

        // Memoria baja solo si la ventana está oculta y no hay llamada.
        // Nunca se suspende el motor (TrySuspend) y en llamada se usa siempre el nivel normal.
        private void ApplyMemoryLevel()
        {
            if (_web.CoreWebView2 == null) return;
            try
            {
                bool low = !_inCall && !Visible;
                _web.CoreWebView2.MemoryUsageTargetLevel = low
                    ? CoreWebView2MemoryUsageTargetLevel.Low
                    : CoreWebView2MemoryUsageTargetLevel.Normal;
            }
            catch (Exception ex)
            {
                Logger.Warn("No se pudo ajustar el nivel de memoria: " + ex.Message);
            }
        }
    }
}
