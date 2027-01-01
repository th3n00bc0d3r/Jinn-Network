using System.Collections.Concurrent;
using System.ComponentModel;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Runtime.InteropServices;
using Jinn.Core;

namespace Jinn.App;

public static class Ui
{
    public static Brush Brush(string key) => (Brush)Application.Current.Resources[key];
    public static string Bytes(double n)
    {
        string[] u = ["B", "KB", "MB", "GB", "TB"]; int i = 0;
        while (n >= 1000 && i < 4) { n /= 1000; i++; }
        return (i > 0 && n < 10 ? n.ToString("0.0", CultureInfo.InvariantCulture) : n.ToString("0", CultureInfo.InvariantCulture)) + " " + u[i];
    }
    public static string Rate(double n) => Bytes(n) + "/s";
    public static string Ago(DateTime utc)
    {
        var t = DateTime.UtcNow - utc;
        return t.TotalSeconds < 60 ? "just now" : t.TotalMinutes < 60 ? $"{(int)t.TotalMinutes} min ago" : t.TotalHours < 24 ? $"{(int)t.TotalHours} h ago" : utc.ToLocalTime().ToString("d MMM");
    }

    static readonly Dictionary<string, string> Countries = Load();
    static Dictionary<string, string> Load()
    {
        using var r = new StreamReader(typeof(Ui).Assembly.GetManifestResourceStream("countries")!);
        return r.ReadToEnd().Split('\n').Select(l => l.Split('|')).Where(p => p[0].Length == 2).ToDictionary(p => p[0], p => p[1]);
    }
    public static string Country(string cc)
    {
        if (cc == "LAN") return "Local network";
        if (cc == "") return "Unknown location";
        if (Countries.TryGetValue(cc, out var n)) return n;
        try { return new RegionInfo(cc).EnglishName; } catch (ArgumentException) { return cc; }
    }

    public static string Service(int port) => port switch { 443 => "https", 80 => "http", 53 => "DNS", 22 => "SSH", 25 or 465 or 587 => "email sending", 993 or 143 => "email", 3389 => "remote desktop", 123 => "time", 445 => "file sharing", 853 => "encrypted DNS", _ => "" };
    public static string Endpoint(int proto, int port)
    {
        var p = proto == 17 ? "UDP" : proto == 6 ? "TCP" : proto == 0 ? "Any protocol" : $"Protocol {proto}";
        var s = Service(port);
        return port == 0 ? p : $"{p} port {port}" + (s == "" ? "" : $" ({s})");
    }

    public static string Describe(Rule r)
    {
        var s = r.Scope switch { Scope.AnyServer => "Any server", Scope.LocalNetwork => "Local network", Scope.Domain => $"{r.Target} and its subdomains", _ => r.Target };
        if (r.Direction == Direction.Incoming) s = "Incoming from " + char.ToLower(s[0]) + s[1..]; else if (r.Direction == Direction.Both) s += ", both directions";
        if (r.Port != 0 || r.Protocol != 0) s += ", " + Endpoint(r.Protocol, r.Port);
        return s;
    }

    public static string SignerText(AppInfo a) => a.Signer != null ? "Verified publisher: " + a.Signer
        : a.Path == AppPaths.System ? "Part of Windows"
        : a.Path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase) ? "In the Windows folder (no signature inside the file)"
        : "Not signed: the publisher is unknown";

    // ---- app details are read away from the UI thread, then shown on the next refresh
    public sealed record Look(AppInfo Info, ImageSource? Icon) { public string Group { get; } = Apps.GroupKey(Info); }
    static readonly ConcurrentDictionary<string, Look> Looks = new(StringComparer.OrdinalIgnoreCase);
    static readonly ConcurrentDictionary<string, bool> Loading = new(StringComparer.OrdinalIgnoreCase);
    public static Look App(string path)
    {
        if (Looks.TryGetValue(path, out var l)) return l;
        if (Loading.TryAdd(path, true)) ThreadPool.QueueUserWorkItem(_ => Looks[path] = Read(path));
        return new(new(path, path == "" ? "Any app" : Path.GetFileNameWithoutExtension(path), "", "", null, false), null);
    }
    public static Look AppNow(string path) => Looks.GetOrAdd(path, Read);
    static Look Read(string path)
    {
        ImageSource? img = null;
        try
        {
            var file = File.Exists(path) ? path : Path.Combine(Environment.SystemDirectory, path == AppPaths.System ? "ntoskrnl.exe" : "svchost.exe");
            using var i = System.Drawing.Icon.ExtractIcon(file, 0, 48) ?? System.Drawing.Icon.ExtractAssociatedIcon(file);
            if (i != null) { img = Imaging.CreateBitmapSourceFromHIcon(i.Handle, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions()); img.Freeze(); }
        }
        catch (Exception e) when (e is IOException or ArgumentException or UnauthorizedAccessException or COMException or Win32Exception) { }
        return new(path == "" ? new("", "Any app", "", "", null, false) : Apps.Get(path), img);
    }

    [DllImport("dwmapi")] static extern int DwmSetWindowAttribute(nint h, int attr, ref int v, int size);
    public static void Dark(Window w) => w.SourceInitialized += (_, _) =>
    {
        int on = 1, round = 2; var h = new WindowInteropHelper(w).Handle;
        DwmSetWindowAttribute(h, 20, ref on, 4); DwmSetWindowAttribute(h, 33, ref round, 4);
    };

    public static TextBlock Text(string s, string style = "", Thickness? m = null, bool wrap = false)
    {
        var t = new TextBlock { Text = s, ToolTip = wrap || s.Length < 34 ? null : s };
        if (style != "") t.Style = (Style)Application.Current.Resources[style];
        if (m is { } x) t.Margin = x;
        if (wrap) t.TextWrapping = TextWrapping.Wrap;
        return t;
    }
    public static Button Button(string s, Action click, string style = "", Thickness? m = null)
    {
        var b = new Button { Content = s }; b.Click += (_, _) => click();
        if (style != "") b.Style = (Style)Application.Current.Resources[style];
        if (m is { } x) b.Margin = x;
        return b;
    }

    /// <summary>Shows a question and returns the index of the chosen button, or -1.</summary>
    public static int Choose(Window? owner, string title, string text, params string[] buttons) => ChooseWindow(owner, title, text, buttons, out var pick).ShowDialog() == true ? pick() : -1;
    public static Window ChooseWindow(Window? owner, string title, string text, string[] buttons, out Func<int> pick)
    {
        int chosen = -1; pick = () => chosen;
        var w = new Window { Title = title, Width = 540, SizeToContent = SizeToContent.Height, ResizeMode = ResizeMode.NoResize, ShowInTaskbar = false, Background = Brush("Bg"), Foreground = Brush("Text"), FontFamily = (FontFamily)Application.Current.Resources["Ui"], FontSize = 13 };
        if (owner is { IsVisible: true }) { w.Owner = owner; w.WindowStartupLocation = WindowStartupLocation.CenterOwner; } else w.WindowStartupLocation = WindowStartupLocation.CenterScreen;
        Dark(w);
        var p = new StackPanel { Margin = new(24, 18, 24, 22) };
        p.Children.Add(Text(title, "H", new(0, 0, 0, 8), true)); p.Children.Add(Text(text, "", null, true));
        var row = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right, Margin = new(0, 20, 0, 0) };
        for (int i = 0; i < buttons.Length; i++) { int n = i; row.Children.Add(Button(buttons[i], () => { chosen = n; w.DialogResult = true; }, i == buttons.Length - 1 ? "Primary" : "", new(8, 6, 0, 0))); }
        p.Children.Add(row); w.Content = p;
        w.PreviewKeyDown += (_, e) => { if (e.Key == Key.Escape) w.Close(); };
        return w;
    }
}

/// <summary>A line in the connection list: an app, or one of its servers.</summary>
public sealed class Row : INotifyPropertyChanged
{
    public required string Key, App; public string? Host;
    /// <summary>The program files this row stands for. More than one when it groups copies of an app.</summary>
    public string[] Apps = []; public int Level;
    public bool Has(string app) => Apps.Contains(app, StringComparer.OrdinalIgnoreCase);
    public string Tip => Host ?? (Apps.Length > 1 ? Name : App); public Flow? Flow;
    public double Bytes; public DateTime Last;
    public event PropertyChangedEventHandler? PropertyChanged;
    readonly Dictionary<string, object?> _v = [];
    T Get<T>([System.Runtime.CompilerServices.CallerMemberName] string n = "") => _v.TryGetValue(n, out var v) ? (T)v! : default!;
    void Set(object? v, [System.Runtime.CompilerServices.CallerMemberName] string n = "") { if (_v.TryGetValue(n, out var o) && Equals(o, v)) return; _v[n] = v; PropertyChanged?.Invoke(this, new(n)); }
    public string Name { get => Get<string>(); set => Set(value); }
    public string Sub { get => Get<string>(); set => Set(value); }
    public string Total { get => Get<string>(); set => Set(value); }
    public ImageSource? Icon { get => Get<ImageSource?>(); set => Set(value); }
    public double InW { get => Get<double>(); set => Set(value); }
    public double OutW { get => Get<double>(); set => Set(value); }
    public string Chevron { get => Get<string>(); set => Set(value); }
    public Brush AllowInk { get => Get<Brush>(); set => Set(value); }
    public Brush DenyInk { get => Get<Brush>(); set => Set(value); }
    public GridLength Indent => new(22 * (Level + 1));
}

/// <summary>Download above the line, upload below it, on one shared scale.</summary>
public sealed class TrafficChart : FrameworkElement
{
    public bool Compact { get; set; }
    (double In, double Out)[] _d = []; Func<int, string> _label = _ => ""; string _unit = ""; bool _bars; int _hover = -1;
    public TrafficChart() { MouseMove += (_, e) => Hover(e.GetPosition(this).X); MouseLeave += (_, _) => { _hover = -1; InvalidateVisual(); }; }

    public void Show((double, double)[] data, bool bars, string unit, Func<int, string> label) { _d = data; _bars = bars; _unit = unit; _label = label; InvalidateVisual(); }

    double Left => Compact ? 0 : 62;
    void Hover(double x) { double w = ActualWidth - Left; _hover = _d.Length == 0 || x < Left || w <= 0 ? -1 : Math.Clamp((int)((x - Left) / w * _d.Length), 0, _d.Length - 1); InvalidateVisual(); }

    static readonly Typeface Face = new("Segoe UI");
    FormattedText T(string s, string brush = "Muted", double size = 11) => new(s, CultureInfo.CurrentUICulture, FlowDirection.LeftToRight, Face, size, Ui.Brush(brush), VisualTreeHelper.GetDpi(this).PixelsPerDip);

    static double Nice(double v)
    {
        if (v <= 1000) return 1000;
        double p = Math.Pow(10, Math.Floor(Math.Log10(v)));
        foreach (var m in new[] { 1, 2, 5, 10 }) if (v <= m * p) return m * p;
        return 10 * p;
    }

    protected override void OnRender(DrawingContext g)
    {
        double W = ActualWidth, H = ActualHeight - (Compact ? 0 : 18);
        g.DrawRectangle(Brushes.Transparent, null, new(0, 0, W, ActualHeight)); // keeps the whole area hoverable
        if (W < 80 || H < 30) return;
        double l = Left, w = W - l;
        double maxIn = Nice(_d.Length == 0 ? 0 : _d.Max(x => x.In)), maxOut = Nice(_d.Length == 0 ? 0 : _d.Max(x => x.Out));
        // Same bytes-per-pixel on both sides; each side only gets the room it needs, with a minimum so labels fit.
        double share = Math.Clamp(maxIn / (maxIn + maxOut), .3, .7), mid = Math.Round(H * share), scale = Math.Min(mid / maxIn, (H - mid) / maxOut);
        var line = new Pen(Ui.Brush("Line"), 1);
        g.DrawLine(line, new(l, mid + .5), new(W, mid + .5));
        if (!Compact)
        {
            void Tick(double y, string s) { var t = T(s); g.DrawText(t, new(l - t.Width - 8, Math.Clamp(y - t.Height / 2, 0, H - t.Height))); g.DrawLine(new Pen(Ui.Brush("Line"), 1) { DashStyle = DashStyles.Dot }, new(l, y + .5), new(W, y + .5)); }
            Tick(mid - maxIn * scale, Ui.Bytes(maxIn) + _unit); if (maxOut * scale > 14) Tick(mid + maxOut * scale - 1, Ui.Bytes(maxOut) + _unit);
            var zero = T("0"); g.DrawText(zero, new(l - zero.Width - 8, mid - zero.Height / 2));
        }
        int n = _d.Length; if (n == 0) return;
        double step = w / n;
        foreach (bool up in new[] { false, true })
        {
            var brush = Ui.Brush(up ? "Up" : "Accent"); double sign = up ? 1 : -1;
            if (_bars)
            {
                double bw = Math.Min(24, Math.Max(2, step - 2));
                for (int i = 0; i < n; i++)
                {
                    double h = (up ? _d[i].Out : _d[i].In) * scale; if (h < .5) continue;
                    double x = l + i * step + (step - bw) / 2, r = Math.Min(4, Math.Min(bw / 2, h));
                    var geo = new StreamGeometry();
                    using (var c = geo.Open())
                    {
                        double b = mid + (up ? 1 : 0), e = b + sign * h; var sweep = up ? SweepDirection.Counterclockwise : SweepDirection.Clockwise;
                        c.BeginFigure(new(x, b), true, true); c.LineTo(new(x, e - sign * r), false, false); c.ArcTo(new(x + r, e), new(r, r), 0, false, sweep, false, false);
                        c.LineTo(new(x + bw - r, e), false, false); c.ArcTo(new(x + bw, e - sign * r), new(r, r), 0, false, sweep, false, false); c.LineTo(new(x + bw, b), false, false);
                    }
                    geo.Freeze(); g.DrawGeometry(brush, null, geo);
                }
            }
            else
            {
                Point P(int i) => new(l + (i + .5) * step, mid + sign * (up ? _d[i].Out : _d[i].In) * scale);
                StreamGeometry Make(bool fill) { var s = new StreamGeometry(); using (var c = s.Open()) { c.BeginFigure(fill ? new(P(0).X, mid) : P(0), fill, fill); for (int i = fill ? 0 : 1; i < n; i++) c.LineTo(P(i), !fill, true); if (fill) c.LineTo(new(P(n - 1).X, mid), false, false); } s.Freeze(); return s; }
                var soft = brush.Clone(); soft.Opacity = .28; g.DrawGeometry(soft, null, Make(true)); g.DrawGeometry(null, new Pen(brush, 1.6) { LineJoin = PenLineJoin.Round }, Make(false));
            }
        }
        if (!Compact)
            for (int k = 0, parts = Math.Min(6, n); k < parts; k++)
            {
                int i = parts == 1 ? 0 : (int)Math.Round(k * (n - 1.0) / (parts - 1)); var t = T(_label(i));
                g.DrawText(t, new(Math.Clamp(l + (i + .5) * step - t.Width / 2, l, W - t.Width), H + 3));
            }
        if (_hover >= 0 && _hover < n)
        {
            double x = l + (_hover + .5) * step; g.DrawLine(new Pen(Ui.Brush("Muted"), 1), new(x, 0), new(x, H));
            var a = T(_label(_hover), "Text", 12); var b = T($"Down {Ui.Bytes(_d[_hover].In)}{_unit}", "Text"); var c = T($"Up {Ui.Bytes(_d[_hover].Out)}{_unit}", "Text");
            double tw = Math.Max(a.Width, Math.Max(b.Width, c.Width) + 12) + 18, tx = x + 10 + tw > W ? x - 10 - tw : x + 10;
            g.DrawRoundedRectangle(Ui.Brush("Raised"), new Pen(Ui.Brush("Muted"), .6), new(tx, 2, tw, 56), 7, 7);
            g.DrawText(a, new(tx + 9, 6)); g.DrawEllipse(Ui.Brush("Accent"), null, new(tx + 13, 31), 3.5, 3.5); g.DrawText(b, new(tx + 21, 23)); g.DrawEllipse(Ui.Brush("Up"), null, new(tx + 13, 46), 3.5, 3.5); g.DrawText(c, new(tx + 21, 38));
        }
    }
}
