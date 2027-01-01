using System.Windows;
using System.Windows.Threading;
using Jinn.Core;
using Forms = System.Windows.Forms;

namespace Jinn.App;

public partial class App : Application
{
    IEngine? _e; readonly CancellationTokenSource _stop = new(); MainWindow? _main; Forms.NotifyIcon? _tray; ControlCenter? _center; Mutex? _one; EventWaitHandle? _show;
    Queue<Ask> _asks = new(); AlertWindow? _alert; DateTime _told, _centerClosed;

    protected override void OnStartup(StartupEventArgs a)
    {
        base.OnStartup(a);
        int demo = Array.IndexOf(a.Args, "--demo");
        if (demo >= 0) { _ = Demo.Run(a.Args[demo + 1]); return; }

        int st = Array.IndexOf(a.Args, "--startup"); // used by install.ps1
        if (st >= 0) { Shutdown(global::Jinn.App.Startup.Set(a.Args[st + 1] == "on") == null ? 0 : 1); return; }

        _one = new Mutex(true, @"Global\JinnNetwork-App", out bool first);
        _show = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\JinnNetwork-Show");
        if (!first) { _show.Set(); Shutdown(); return; }
        ThreadPool.RegisterWaitForSingleObject(_show, (_, _) => Dispatcher.BeginInvoke(ShowMain), null, -1, false);
        try { int dir = Array.IndexOf(a.Args, "--data"); _e = Open(dir >= 0 ? Path.GetFullPath(a.Args[dir + 1]) : null); }
        catch (Exception e) { Ui.Choose(null, "Jinn Network could not start", e.Message, "Close"); Shutdown(1); return; }
        _e.Changed += () => Dispatcher.BeginInvoke(() => { TrayText(); if (_alert != null && !Open(_alert.Ask)) _alert.Close(); });
        DispatcherUnhandledException += (_, x) => { if (x.Exception is EngineException) { x.Handled = true; Ui.Choose(_main, "That did not work", x.Exception.Message, "OK"); } };
        _ = Listen();
        Tray();
        SessionEnding += (_, _) => Quit();
        if (!a.Args.Contains("--tray")) ShowMain();
    }

    /// <summary>Uses the installed service if there is one. Otherwise the firewall runs inside this program.</summary>
    static IEngine Open(string? dir)
    {
        if (dir == null)
            using (var s = System.ServiceProcess.ServiceController.GetServices().FirstOrDefault(x => x.ServiceName == "JinnNetwork"))
                if (s != null)
                {
                    if (s.Status == System.ServiceProcess.ServiceControllerStatus.Stopped) s.Start();
                    s.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Running, TimeSpan.FromSeconds(20));
                    return new EngineClient();
                }
        return new Engine(Engine.GeoData(), new() { Dir = dir ?? Store.DefaultDir }); // --data: another settings folder, for trying things out
    }

    async Task Listen()
    {
        while (!_stop.IsCancellationRequested)
            try
            {
                if (await _e!.NextNotice(_stop.Token) is not { } n) continue;
                if (n.Ask != null) { _asks.Enqueue(n.Ask); NextAsk(); } else Tell(n);
            }
            catch (OperationCanceledException) { return; }
    }

    void WantTraffic() => _e!.WantTraffic = _center != null || _main is { IsVisible: true } && _main.WindowState != WindowState.Minimized;

    void ShowMain()
    {
        if (_main == null) { _main = new MainWindow(_e!); _main.IsVisibleChanged += (_, _) => WantTraffic(); _main.StateChanged += (_, _) => WantTraffic(); }
        _main.Show(); if (_main.WindowState == WindowState.Minimized) _main.WindowState = WindowState.Normal; _main.Activate();
    }

    /// <summary>Still needs an answer: Active is on and no rule covers it yet.</summary>
    bool Open(Ask q) => _e!.Config.Mode == Mode.Ask && !_e.Paused && _e.Decide(q.App, q.HasName ? [q.Host] : [], q.Ip, q.Port, q.Protocol) == null;
    static bool Same(Ask a, Ask b) => a.App.Equals(b.App, StringComparison.OrdinalIgnoreCase);

    void NextAsk()
    {
        if (_alert != null) return;
        while (_asks.TryDequeue(out var q))
        {
            if (!Open(q)) continue; // an earlier answer may already cover this one
            var w = _alert = new AlertWindow(_e!, q, _asks.Where(x => !Same(x, q)).Select(x => x.App).Distinct(StringComparer.OrdinalIgnoreCase).Count());
            // "Decide later" is about the app, so do not go on with its other servers.
            w.Closed += (_, _) => { _alert = null; if (w.Later) _asks = new(_asks.Where(x => !Same(x, q))); NextAsk(); };
            w.Show(); return;
        }
    }

    void Tell(Notice n)
    {
        if (DateTime.UtcNow - _told < TimeSpan.FromSeconds(10)) return;
        _told = DateTime.UtcNow; _tray?.ShowBalloonTip(4000, Ui.AppNow(n.DeniedApp!).Info.Name + " was denied", n.DeniedHost!, Forms.ToolTipIcon.None);
    }

    void Tray()
    {
        using var s = GetResourceStream(new Uri("Assets/jinn.ico", UriKind.Relative)).Stream;
        _tray = new Forms.NotifyIcon { Icon = new System.Drawing.Icon(s, Forms.SystemInformation.SmallIconSize), Visible = true };
        var m = new Forms.ContextMenuStrip(); m.Items.Add("Open monitor", null, (_, _) => ShowMain()); m.Items.Add("Rules", null, (_, _) => { ShowMain(); _main!.Go("Rules"); }); m.Items.Add(new Forms.ToolStripSeparator()); m.Items.Add(_e!.IsService ? "Quit (protection stays on)" : "Quit and stop protection", null, (_, _) => Quit());
        _tray.ContextMenuStrip = m;
        _tray.MouseClick += (_, e) =>
        {
            if (e.Button != Forms.MouseButtons.Left || DateTime.UtcNow - _centerClosed < TimeSpan.FromMilliseconds(300)) return;
            if (_center != null) { _center.Activate(); return; }
            _center = new ControlCenter(_e!, ShowMain); _center.Closed += (_, _) => { _center = null; _centerClosed = DateTime.UtcNow; WantTraffic(); }; WantTraffic(); _center.Show(); _center.Activate();
        };
        TrayText();
        var t = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) }; t.Tick += (_, _) => { t.Stop(); ShowBesideClock(); }; t.Start();
    }

    /// <summary>Windows 11 hides new icons behind the ^ arrow. Ask for a visible place once, and leave any choice the person has made alone.</summary>
    void ShowBesideClock()
    {
        try
        {
            using var all = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Control Panel\NotifyIconSettings");
            foreach (var id in all?.GetSubKeyNames() ?? [])
            {
                using var k = all!.OpenSubKey(id, true);
                // Known folders are stored as an id, so compare the end of the path.
                var mine = Path.Combine(Path.GetFileName(Path.GetDirectoryName(Environment.ProcessPath))!, Path.GetFileName(Environment.ProcessPath)!);
                if (k?.GetValue("ExecutablePath") is not string p || !p.EndsWith("\\" + mine, StringComparison.OrdinalIgnoreCase) || k.GetValue("IsPromoted") != null) continue;
                k.SetValue("IsPromoted", 1, Microsoft.Win32.RegistryValueKind.DWord);
                if (_tray != null) { _tray.Visible = false; _tray.Visible = true; }
            }
        }
        catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
    }
    void TrayText() { if (_tray != null && _e != null) _tray.Text = "Jinn Network: " + (_e.Paused ? "paused" : _e.Problem != null ? "needs attention" : _e.Config.Mode switch { Mode.Allow => "passive, new apps are allowed", Mode.Ask => "active, new apps need your approval", _ => "new apps are denied" }); }

    void Quit()
    {
        _stop.Cancel();
        if (_tray != null) { _tray.Visible = false; _tray.Dispose(); _tray = null; }
        if (_main != null) { _main.AllowClose = true; _main.Close(); }
        _e?.Dispose(); Shutdown();
    }
}
