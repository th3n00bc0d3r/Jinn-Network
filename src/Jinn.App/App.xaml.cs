using System.Windows;
using System.Windows.Threading;
using Jinn.Core;
using Forms = System.Windows.Forms;

namespace Jinn.App;

public partial class App : Application
{
    IEngine? _e; readonly CancellationTokenSource _stop = new(); MainWindow? _main; Forms.NotifyIcon? _tray; ControlCenter? _center; Mutex? _one; EventWaitHandle? _show;
    readonly Queue<Ask> _asks = new(); AlertWindow? _alert; DateTime _told, _centerClosed;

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
        _e.Changed += () => Dispatcher.BeginInvoke(TrayText);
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

    void NextAsk()
    {
        if (_alert != null) return;
        while (_asks.TryDequeue(out var q))
        {
            // An earlier answer may already cover this one.
            if (_e!.Config.Mode != Mode.Ask || _e.Decide(q.App, q.HasName ? [q.Host] : [], q.Ip, q.Port, q.Protocol) != null) continue;
            _alert = new AlertWindow(_e, q, _asks.Count); _alert.Closed += (_, _) => { _alert = null; NextAsk(); }; _alert.Show(); return;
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
    }
    void TrayText() { if (_tray != null && _e != null) _tray.Text = "Jinn Network: " + (_e.Paused ? "paused" : _e.Problem != null ? "needs attention" : _e.Config.Mode switch { Mode.Allow => "allowing new connections", Mode.Ask => "asking about new connections", _ => "denying new connections" }); }

    void Quit()
    {
        _stop.Cancel();
        if (_tray != null) { _tray.Visible = false; _tray.Dispose(); _tray = null; }
        if (_main != null) { _main.AllowClose = true; _main.Close(); }
        _e?.Dispose(); Shutdown();
    }
}
