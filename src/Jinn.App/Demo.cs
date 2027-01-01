using System.Net;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Jinn.Core;
using Microsoft.Web.WebView2.Core;

namespace Jinn.App;

/// <summary>--demo FOLDER: fills the windows with invented traffic, saves pictures of them and quits. No filters, no monitoring.</summary>
static class Demo
{
    public static async Task Run(string folder)
    {
        int code = 0; var data = Path.Combine(Path.GetTempPath(), "jinn-demo-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(folder);
            // Invented network and country, so the pictures show nothing about this PC.
            MainWindow.Home = "DE";
            using var e = new Engine(Engine.GeoData(), new() { Dir = data, Protect = false, Enforce = false, Watch = false, Network = "Home Wi-Fi" });
            Fill(e);
            var w = new MainWindow(e) { Width = 1440, Height = 880, WindowStartupLocation = WindowStartupLocation.Manual, Left = 40, Top = 40, ShowActivated = false };
            w.Show();
            for (int i = 0; i < 100 && !w.MapReady; i++) await Task.Delay(100);
            if (!w.MapReady) throw new InvalidOperationException("The map did not load.");
            w.Expand(Installer + @"\{5FC310F5-6FD2-4FC8-BC0A-11E5916671BF}\setup.exe"); w.Expand(Edge); await Task.Delay(1500); await Shot(w, folder, "1-monitor");
            w.List.SelectedItem = null; w.R2.IsChecked = true; await Task.Delay(1500); await Shot(w, folder, "2-history");
            foreach (var (p, n) in new[] { ("Rules", "3-rules"), ("Blocklists", "4-blocklists"), ("Settings", "5-settings") }) { w.Go(p); await Task.Delay(400); await Shot(w, folder, n); }
            var al = new AlertWindow(e, new(Path.Combine(Environment.SystemDirectory, "curl.exe"), "telemetry.example.com", true, IPAddress.Parse("93.184.215.14"), 443, 6, "US"), 2); al.Show(); await Task.Delay(900); await Shot(al, folder, "6-alert"); al.ShowOptions(true); await Task.Delay(300); await Shot(al, folder, "6-alert-options"); al.Close();
            var cc = new ControlCenter(e, () => { }) { Stay = true, ShowActivated = false }; cc.Show(); await Task.Delay(700); await Shot(cc, folder, "7-control-centre"); cc.Close();
            var ed = new RuleEditor(new Rule { App = Edge, Action = RuleAction.Deny, Scope = Scope.Domain, Target = "doubleclick.net" }, ["Home"]) { ShowActivated = false }; ed.Show(); await Task.Delay(400); await Shot(ed, folder, "8-editor"); ed.Close();
            var q = Ui.ChooseWindow(w, "Turn on Active?", "A new app gets no internet access until you allow it in a notification.", ["Cancel", "Ask about every app", "Keep seen apps working"], out _); q.Show(); await Task.Delay(300); await Shot(q, folder, "9-question"); q.Close();
            w.AllowClose = true; w.Close();
        }
        catch (Exception x) { File.WriteAllText(Path.Combine(folder, "error.txt"), x.ToString()); code = 1; }
        try { Directory.Delete(data, true); } catch (IOException) { }
        Application.Current.Shutdown(code);
    }

    static readonly string Edge = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), @"Microsoft\Edge\Application\msedge.exe");

    /// <summary>An installer that runs from a new temporary folder each time.</summary>
    const string Installer = @"C:\Users\Demo\AppData\Local\Temp";

    static void Fill(Engine e)
    {
        var sys = Environment.SystemDirectory; var win = Path.GetDirectoryName(sys)!; var rnd = new Random(7);
        (string App, string Host, string Ip, int Port, long In, long Out)[] d =
        [
            (Edge, "www.youtube.com", "142.250.187.206", 443, 48_000_000, 900_000), (Edge, "www.bbc.co.uk", "212.58.233.254", 443, 3_200_000, 210_000), (Edge, "static.lemonde.fr", "80.247.225.1", 443, 1_400_000, 90_000), (Edge, "stats.g.doubleclick.net", "142.250.102.157", 443, 0, 0), (Edge, "www.abc.net.au", "203.2.218.214", 443, 900_000, 60_000),
            (Path.Combine(win, "explorer.exe"), "www.bing.com", "204.79.197.200", 443, 640_000, 120_000), (Path.Combine(sys, "svchost.exe"), "download.windowsupdate.com", "13.107.4.50", 80, 21_000_000, 340_000), (Path.Combine(sys, "svchost.exe"), "time.windows.com", "20.101.57.9", 123, 4_000, 4_000),
            (Path.Combine(sys, "curl.exe"), "registro.br", "200.160.2.3", 443, 420_000, 30_000), (Path.Combine(sys, "curl.exe"), "www.u-tokyo.ac.jp", "210.152.243.234", 443, 2_100_000, 50_000), (Path.Combine(sys, "OpenSSH", "ssh.exe"), "192.168.1.20", "192.168.1.20", 22, 180_000, 5_600_000), (Path.Combine(sys, "mstsc.exe"), "office.example.za", "196.25.1.1", 3389, 6_800_000, 1_900_000),
            (Installer + @"\{5FC310F5-6FD2-4FC8-BC0A-11E5916671BF}\setup.exe", "downloads.example.com", "93.184.215.14", 443, 5_200_000, 40_000), (Installer + @"\{65A63583-340B-47D6-BC1B-5B879704F55E}\setup.exe", "downloads.example.com", "93.184.215.14", 443, 1_100_000, 20_000), (Installer + @"\{6B4BFAA6-9597-453D-9CFA-B2B6395345F0}\setup.exe", "www.example.com", "93.184.215.15", 443, 300_000, 9_000),
        ];
        foreach (var x in d) { var ip = IPAddress.Parse(x.Ip); if (x.Host != x.Ip) e.Dns.Add(x.Host, [ip]); if (x.In == 0) for (int i = 0; i < 14; i++) e.Traffic.Deny(x.App, ip, x.Port, 6); }
        for (int t = 0; t < 300; t++)
        {
            foreach (var x in d.Where(x => x.In > 0)) { double k = rnd.NextDouble() < .3 ? rnd.NextDouble() * 2 / 300 : .002; k *= 1 + Math.Sin(t / 14.0 + x.Port); if (t > 290) k = .002; e.Traffic.Add(x.App, IPAddress.Parse(x.Ip), x.Port, x.Port == 123 ? 17 : 6, (long)(x.In * k), (long)(x.Out * k * 2.5)); }
            e.Traffic.Tick();
        }
        for (int h = 24 * 29; h > 0; h--) foreach (var x in d.Where(x => x.In > 0)) if (rnd.Next(5) == 0) e.Store.AddUsage(Store.Hour(DateTime.UtcNow.AddHours(-h)), [new(x.App, x.Host, e.Geo.Country(IPAddress.Parse(x.Ip)), (long)(x.In * rnd.NextDouble()), (long)(x.Out * rnd.NextDouble()), 3, 0)]);
        e.Update(c => c.Profiles.AddRange([new() { Name = "Home", Networks = ["Home Wi-Fi"] }, new() { Name = "Public Wi-Fi" }]));
        e.Put(new Rule { App = Edge, Action = RuleAction.Allow }); e.Put(new Rule { Action = RuleAction.Deny, Scope = Scope.Domain, Target = "doubleclick.net", Note = "Advertising" });
        e.Put(new Rule { App = Path.Combine(sys, "mstsc.exe"), Action = RuleAction.Allow, Scope = Scope.Host, Target = "office.example.za", Port = 3389, Protocol = 6, Profile = "Home" }); e.Put(new Rule { App = Path.Combine(sys, "curl.exe"), Action = RuleAction.Deny, Expires = DateTime.UtcNow.AddHours(1) });
    }

    static async Task Shot(Window w, string folder, string name)
    {
        w.UpdateLayout(); var root = (FrameworkElement)w.Content; var size = new Size(w.ActualWidth, w.ActualHeight); BitmapImage? map = null; var v = new DrawingVisual();
        if (w is MainWindow m && m.PageMonitor.IsVisible)
        {
            using var s = new MemoryStream(); await m.Map.CoreWebView2.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png, s); s.Position = 0;
            map = new BitmapImage(); map.BeginInit(); map.CacheOption = BitmapCacheOption.OnLoad; map.StreamSource = s; map.EndInit();
        }
        using (var g = v.RenderOpen())
        {
            if (!w.AllowsTransparency) g.DrawRectangle(w.Background, null, new(size));
            var box = VisualTreeHelper.GetDescendantBounds(root); box.Offset(root.Margin.Left, root.Margin.Top);
            g.DrawRectangle(new VisualBrush(root) { Stretch = Stretch.None, AlignmentX = AlignmentX.Left, AlignmentY = AlignmentY.Top }, null, box);
            if (map != null) { var x = ((MainWindow)w).Map; g.DrawImage(map, new(x.TranslatePoint(new(), root), x.RenderSize)); }
        }
        var b = new RenderTargetBitmap((int)size.Width, (int)size.Height, 96, 96, PixelFormats.Pbgra32); if (w.AllowsTransparency) b.Render(root); else b.Render(v);
        var p = new PngBitmapEncoder(); p.Frames.Add(BitmapFrame.Create(b)); using var f = File.Create(Path.Combine(folder, name + ".png")); p.Save(f);
    }
}
