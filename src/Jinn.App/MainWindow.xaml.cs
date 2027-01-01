using System.Collections.ObjectModel;
using System.Globalization;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Jinn.Core;
using Microsoft.Web.WebView2.Core;

namespace Jinn.App;

public partial class MainWindow : Window
{
    readonly IEngine _e; readonly ObservableCollection<Row> _rows = []; readonly HashSet<string> _open = new(StringComparer.OrdinalIgnoreCase);
    string _country = "", _inspected = "?", _mapSent = "", _ruleSide = "All"; bool _mapReady, _busy, _historyBusy, _settling; int _range; List<Flow> _history = []; (double, double)[] _historyChart = [];
    DateTime _historyAt; string _historyFor = "";
    public bool AllowClose;
    /// <summary>Where the map draws this PC. Taken from Windows region settings, never looked up online.</summary>
    public static string Home = RegionInfo.CurrentRegion.TwoLetterISORegionName;

    public MainWindow(IEngine e)
    {
        _e = e; _settling = true; InitializeComponent(); _settling = false; Ui.Dark(this);
        List.ItemsSource = _rows;
        _e.Second += OnSecond; _e.Changed += OnChanged;
        Loaded += async (_, _) => await StartMap();
        StateChanged += (_, _) => Root.Margin = WindowState == WindowState.Maximized ? new(7) : new(0);
        IsVisibleChanged += (_, _) => { if (IsVisible) Refresh(); };
        Closing += (_, a) => { if (AllowClose) return; a.Cancel = true; if (_e.Config.KeepTaskbarButton) WindowState = WindowState.Minimized; else Hide(); };
        Closed += (_, _) => { _e.Second -= OnSecond; _e.Changed -= OnChanged; Map.Dispose(); };
        ShowMode();
    }

    void OnSecond() { if (_busy) return; _busy = true; Dispatcher.BeginInvoke(() => { try { if (IsVisible && WindowState != WindowState.Minimized) Refresh(); } finally { _busy = false; } }); }
    void OnChanged() => Dispatcher.BeginInvoke(() =>
    {
        ShowMode(); _inspected = "?"; Refresh();
        if (PageRules.IsVisible) FillRules();
        if (PageLists.IsVisible) FillLists();
        if (PageSettings.IsVisible) FillSettings();
    });

    // ---- frame ------------------------------------------------------------------------------

    void Minimise(object s, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    void Maximise(object s, RoutedEventArgs e) => WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    void CloseClick(object s, RoutedEventArgs e) => Close();
    void ResumeClick(object s, RoutedEventArgs e) => _e.Resume();

    public void Go(string page) => (page switch { "Rules" => NavRules, "Blocklists" => NavLists, "Settings" => NavSettings, _ => NavMonitor }).IsChecked = true;
    void Nav(object s, RoutedEventArgs e)
    {
        if (_settling) return;
        PageMonitor.Visibility = Vis(NavMonitor); PageRules.Visibility = Vis(NavRules); PageLists.Visibility = Vis(NavLists); PageSettings.Visibility = Vis(NavSettings);
        if (NavRules.IsChecked == true) FillRules();
        if (NavLists.IsChecked == true) FillLists();
        if (NavSettings.IsChecked == true) FillSettings();
        static Visibility Vis(RadioButton b) => b.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
    }

    void ShowMode()
    {
        (_e.Config.Mode switch { Mode.Allow => ModeAllow, Mode.Ask => ModeAsk, _ => ModeDeny }).IsChecked = true;
        BannerButton.Visibility = _e.Paused ? Visibility.Visible : Visibility.Collapsed;
        BannerText.Text = _e.Paused ? $"The firewall is paused until {_e.PausedUntil.ToLocalTime():HH:mm}. No rules apply right now." : _e.Problem ?? "";
        Banner.Visibility = BannerText.Text == "" ? Visibility.Collapsed : Visibility.Visible;
    }
    void ModeClick(object s, RoutedEventArgs e) { ChangeMode(_e, this, s == ModeAllow ? Mode.Allow : s == ModeAsk ? Mode.Ask : Mode.Deny); ShowMode(); }

    public static void ChangeMode(IEngine e, Window? owner, Mode m)
    {
        if (m == e.Config.Mode) return;
        bool seen = false;
        if (e.Config.Mode == Mode.Allow)
        {
            int c = Ui.Choose(owner, m == Mode.Ask ? "Turn on Active?" : "Block everything without a rule?",
                (m == Mode.Ask ? "A new app gets no internet access until you allow it in a notification." : "Apps without a rule will be blocked, without asking you.") + "\n\nYou can keep the apps Jinn Network has already seen online working. Anything you already deny stays denied.",
                "Cancel", m == Mode.Ask ? "Ask about every app" : "Block every app", "Keep seen apps working");
            if (c < 1) return;
            seen = c == 2;
        }
        e.SetMode(m, seen);
    }

    // ---- monitor -----------------------------------------------------------------------------

    public void Refresh()
    {
        if (PageMonitor.Visibility != Visibility.Visible) return;
        if (_range > 0) LoadHistory();
        var flows = _range == 0 ? _e.Flows() : _history;
        ShowRows(flows); ShowChart(); SendMap(flows); ShowInspector(flows);
        if (_e.Problem != null) ShowMode();
    }

    static string AppKey(string a) => "a|" + a.ToLowerInvariant();
    static string HostKey(string a, string h) => AppKey(a) + "|" + h;

    void ShowRows(List<Flow> all)
    {
        var q = Search.Text.Trim();
        var f = all.Where(x => _country == "" || x.Country == _country)
            .Where(x => q == "" || x.Host.Contains(q, StringComparison.OrdinalIgnoreCase) || x.App.Contains(q, StringComparison.OrdinalIgnoreCase) || Ui.App(x.App).Info.Name.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList();
        var list = Sorted(f.GroupBy(x => Ui.App(x.App).Group)); double max = Math.Max(1, list.Count == 0 ? 1 : list.Max(g => g.Bytes));
        var rules = _e.Rules(); var now = DateTime.UtcNow; var want = new List<Row>(); var old = _rows.ToDictionary(r => r.Key);

        foreach (var g in list)
        {
            var copies = Sorted(g.Items.GroupBy(x => x.App, StringComparer.OrdinalIgnoreCase));
            if (copies.Count == 1) { AddApp(copies[0].Key, copies[0].Items, 0, null); continue; }
            var paths = copies.Select(c => c.Key).ToArray(); var r = Take("g|" + g.Key, paths[0], null, 0, paths); bool open = IsOpen(r);
            var look = Ui.App(paths[0]); r.Name = look.Info.Name; r.Icon = look.Icon; r.Chevron = open ? "\uE70D" : "\uE76C";
            r.Sub = $"{paths.Length} copies, {Servers(g.Items)}";
            Fill(r, g.Items, max); var acts = paths.Select(p => _e.WholeApp(p)?.Action).Distinct().ToList(); Ink(r, acts.Count == 1 ? acts[0] : null, acts.Count == 1);
            want.Add(r);
            if (!open) continue;
            var names = Apps.CopyNames(paths);
            foreach (var c in copies) AddApp(c.Key, c.Items, 1, names[c.Key]);
        }

        void AddApp(string app, List<Flow> items, int level, string? name)
        {
            var look = Ui.App(app); var r = Take(AppKey(app), app, null, level, [app]); bool open = IsOpen(r);
            r.Name = name ?? look.Info.Name; r.Icon = look.Icon; r.Chevron = open ? "\uE70D" : "\uE76C"; r.Sub = Servers(items);
            Fill(r, items, max); var w = _e.WholeApp(app); Ink(r, w?.Action, w != null);
            want.Add(r);
            if (!open) return;
            var hosts = Sort.SelectedIndex switch { 1 => items.OrderByDescending(x => x.Last), 2 => items.OrderBy(x => x.Host), _ => items.OrderByDescending(x => x.In + x.Out) };
            foreach (var x in hosts.Take(200))
            {
                var h = Take(HostKey(app, x.Host), app, x.Host, level + 1, [app]); h.Flow = x;
                h.Name = x.Host; h.Chevron = "";
                h.Sub = Ui.Country(x.Country) + (x.RateIn + x.RateOut > 50 ? $", {Ui.Rate(x.RateIn + x.RateOut)}" : x.Denied > 0 ? $", {x.Denied} denied" : x.Last > DateTime.MinValue ? $", {Ui.Ago(x.Last)}" : "");
                Fill(h, [x], max);
                var best = RuleSet.Decide(rules.Where(k => k.ActiveAt(now, _e.Config.ActiveProfile)), app, [x.Host], x.Ip, x.Port, x.Protocol);
                Ink(h, best?.Action, best is { Scope: Scope.Host } && best.App != "");
                want.Add(h);
            }
        }
        bool IsOpen(Row r) => _open.Contains(r.Key) || q != "" && list.Count < 6;
        List<(string Key, List<Flow> Items, double Bytes)> Sorted(IEnumerable<IGrouping<string, Flow>> groups)
        {
            var x = groups.Select(g => (g.Key, Items: g.ToList(), Bytes: g.Sum(v => (double)v.In + v.Out)));
            return [.. Sort.SelectedIndex switch { 1 => x.OrderByDescending(g => g.Items.Max(v => v.Last)), 2 => x.OrderBy(g => Ui.App(g.Items[0].App).Info.Name, StringComparer.CurrentCultureIgnoreCase).ThenBy(g => g.Key), _ => x.OrderByDescending(g => g.Bytes) }];
        }
        static string Servers(List<Flow> x)
        {
            int n = x.Select(v => v.Host).Distinct().Count(); double rate = x.Sum(v => v.RateIn + v.RateOut); long denied = x.Sum(v => v.Denied);
            return $"{n} server{(n == 1 ? "" : "s")}" + (rate > 50 ? $", {Ui.Rate(rate)}" : denied > 0 ? $", {denied} denied" : "");
        }
        // Change the visible list as little as possible, so scrolling and selection stay put.
        var keep = want.Select(r => r.Key).ToHashSet();
        for (int i = _rows.Count - 1; i >= 0; i--) if (!keep.Contains(_rows[i].Key)) _rows.RemoveAt(i);
        for (int i = 0; i < want.Count; i++)
        {
            if (i < _rows.Count && ReferenceEquals(_rows[i], want[i])) continue;
            int at = _rows.IndexOf(want[i]);
            if (at >= 0) _rows.Move(at, i); else _rows.Insert(i, want[i]);
        }
        Empty.Visibility = _rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        Empty.Text = q != "" || _country != "" ? "Nothing matches the search." : _range == 0 ? "Waiting for network activity…" : "No history for this period yet.";

        // An app gains a level when a second copy of it appears, and a fresh row then picks up the new indent.
        Row Take(string key, string app, string? host, int level, string[] apps) { var r = old.TryGetValue(key, out var o) && o.Level == level ? o : new Row { Key = key, App = app, Host = host, Level = level }; r.Apps = apps; return r; }
        static void Fill(Row r, List<Flow> x, double max)
        {
            double i = x.Sum(v => (double)v.In), o = x.Sum(v => (double)v.Out); r.Bytes = i + o; r.Last = x.Max(v => v.Last);
            r.Total = Ui.Bytes(i + o); r.InW = Math.Round(64 * i / max); r.OutW = Math.Round(64 * o / max);
        }
        static void Ink(Row r, RuleAction? a, bool own)
        {
            var off = Ui.Brush("Off"); var faint = own ? 1 : .7;
            r.AllowInk = a == RuleAction.Allow ? Faded("Good", faint) : off; r.DenyInk = a == RuleAction.Deny ? Faded("Bad", faint) : off;
        }
    }
    static readonly Dictionary<(string, double), Brush> Fades = [];
    static Brush Faded(string k, double o) { if (o == 1) return Ui.Brush(k); if (!Fades.TryGetValue((k, o), out var b)) { b = Ui.Brush(k).Clone(); b.Opacity = o; b.Freeze(); Fades[(k, o)] = b; } return b; }

    void FilterChanged(object s, RoutedEventArgs e) { if (!_settling) Refresh(); }
    void ExpandClick(object s, RoutedEventArgs e) => Toggle((Row)((FrameworkElement)s).DataContext);
    void RowDouble(object s, MouseButtonEventArgs e) { if (List.SelectedItem is Row r) Toggle(r); }
    void RowKey(object s, KeyEventArgs e) { if (e.Key is Key.Left or Key.Right or Key.Enter && List.SelectedItem is Row r) { Toggle(r); e.Handled = true; } }
    void Toggle(Row r) { if (r.Host != null) return; if (!_open.Remove(r.Key)) _open.Add(r.Key); Refresh(); }
    public void Expand(string app) { _open.Add(AppKey(app)); _open.Add("g|" + Ui.AppNow(app).Group); Refresh(); List.SelectedItem = _rows.FirstOrDefault(r => r.Key == AppKey(app)); }
    void RowSelected(object s, SelectionChangedEventArgs e) { _inspected = "?"; if (!_settling) { ShowInspector(_range == 0 ? _e.Flows() : _history); if (_range > 0) { _historyAt = default; LoadHistory(); } } }
    void RowAllow(object s, RoutedEventArgs e) => Set((Row)((FrameworkElement)s).DataContext, RuleAction.Allow);
    void RowDeny(object s, RoutedEventArgs e) => Set((Row)((FrameworkElement)s).DataContext, RuleAction.Deny);

    /// <summary>Sets the rule for a row. Clicking the choice that is already set removes the rule.</summary>
    void Set(Row r, RuleAction a)
    {
        if (r.App == "Unknown process") { Ui.Choose(this, "This app could not be identified", "It had already closed when Windows reported its traffic, so there is no program file to make a rule for.", "OK"); return; }
        if (r.Apps.Length > 1)
        {
            var have = _e.Rules().Where(x => !x.BuiltIn && x.Action == a && x is { Scope: Scope.AnyServer, Port: 0, Protocol: 0 } && r.Apps.Any(p => Counts(x, p))).ToList();
            var todo = r.Apps.Where(p => !(_e.WholeApp(p) is { BuiltIn: false } w && w.Action == a)).ToList();
            if (todo.Count == 0) _e.Remove(have.Select(x => x.Id)); else foreach (var p in todo) _e.Put(new Rule { App = p, Action = a });
            return;
        }
        var rule = new Rule { App = r.App, Action = a };
        if (r.Host != null) (rule.Scope, rule.Target) = System.Net.IPAddress.TryParse(r.Host, out _) ? (Scope.Address, r.Host) : (Scope.Host, r.Host);
        var same = _e.Rules().Where(x => !x.BuiltIn && x.Action == a && x.Scope == rule.Scope && x.Target == rule.Target && x is { Port: 0, Protocol: 0 } && Counts(x, r.App)).ToList();
        // A rule made for another copy of the app counts too, unless this copy has its own answer.
        bool set = r.Host == null ? _e.WholeApp(r.App) is { BuiltIn: false } now && now.Action == a : same.Count > 0;
        if (set && same.Count > 0) _e.Remove(same.Select(x => x.Id)); else _e.Put(rule);
        static bool Counts(Rule x, string app) => x.App.Equals(app, StringComparison.OrdinalIgnoreCase) || x.Follows(app);
    }

    void RangeChanged(object s, RoutedEventArgs e) { if (_settling) return; _range = R1.IsChecked == true ? 1 : R2.IsChecked == true ? 2 : R3.IsChecked == true ? 3 : 0; _historyAt = default; _history = []; _historyChart = []; Refresh(); }

    void LoadHistory()
    {
        var sel = List.SelectedItem as Row; var app = sel?.Key ?? ""; string[] apps = sel?.Apps ?? [""];
        if (_historyBusy || DateTime.UtcNow - _historyAt < TimeSpan.FromSeconds(30) && _historyFor == app) return;
        _historyBusy = true; int range = _range;
        Task.Run(() =>
        {
            var now = DateTime.Now; var (start, count) = Buckets(range, now);
            long from = Store.Hour(start.ToUniversalTime());
            var flows = _e.Totals(from).Select(u => new Flow { App = u.App, Host = u.Host, Country = u.Country, In = u.In, Out = u.Out, Conns = u.Conns, Denied = u.Denied, Ip = System.Net.IPAddress.TryParse(u.Host, out var ip) ? ip : System.Net.IPAddress.None }).ToList();
            var chart = new (double, double)[count];
            foreach (var (h, i, o) in apps.SelectMany(x => _e.Hours(from, x)))
            {
                var t = DateTimeOffset.FromUnixTimeSeconds(h * 3600).LocalDateTime;
                int k = range == 1 ? (int)Math.Floor((t - start).TotalHours + .001) : range == 2 ? (t.Date - start).Days : (t.Year - start.Year) * 12 + t.Month - start.Month;
                if (k >= 0 && k < count) chart[k] = (chart[k].Item1 + i, chart[k].Item2 + o);
            }
            return (flows, chart);
        }).ContinueWith(t => Dispatcher.BeginInvoke(() =>
        {
            _historyBusy = false; if (t.IsFaulted || range != _range) { _historyAt = default; return; }
            (_history, _historyChart) = t.Result; _historyAt = DateTime.UtcNow; _historyFor = app; Refresh();
        }));
    }
    static (DateTime, int) Buckets(int range, DateTime now) => range switch { 1 => (now.Date.AddHours(now.Hour - 23), 24), 2 => (now.Date.AddDays(-29), 30), _ => (new DateTime(now.Year, now.Month, 1).AddMonths(-11), 12) };

    void ShowChart()
    {
        if (_range == 0)
        {
            var d = _e.Recent().Select(x => ((double)x.In, (double)x.Out)).ToArray();
            Chart.Show(d, false, "/s", i => i >= d.Length - 1 ? "now" : d.Length - 1 - i is var s && s >= 60 ? $"{s / 60}:{s % 60:00} ago" : $"{s} s ago");
            ChartTitle.Text = "All apps"; DownText.Text = "Down " + Ui.Rate(d[^1].Item1); UpText.Text = "Up " + Ui.Rate(d[^1].Item2);
            return;
        }
        var start = Buckets(_range, DateTime.Now).Item1; int r = _range;
        Chart.Show(_historyChart, true, "", i => r == 1 ? start.AddHours(i).ToString("HH:mm") : r == 2 ? start.AddDays(i).ToString("d MMM") : start.AddMonths(i).ToString("MMM yyyy"));
        ChartTitle.Text = List.SelectedItem is Row s ? Ui.App(s.App).Info.Name : "All apps";
        DownText.Text = "Downloaded " + Ui.Bytes(_historyChart.Sum(x => x.Item1)); UpText.Text = "Uploaded " + Ui.Bytes(_historyChart.Sum(x => x.Item2));
    }

    // ---- map (Leaflet in WebView2, only ever showing files that ship with the app) --------------

    async Task StartMap()
    {
        try
        {
            var env = await CoreWebView2Environment.CreateAsync(null, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "JinnNetwork", "WebView"));
            await Map.EnsureCoreWebView2Async(env);
            var c = Map.CoreWebView2; var s = c.Settings;
            s.AreDevToolsEnabled = s.AreDefaultContextMenusEnabled = s.IsStatusBarEnabled = s.IsZoomControlEnabled = s.AreBrowserAcceleratorKeysEnabled = s.AreHostObjectsAllowed = false;
            c.SetVirtualHostNameToFolderMapping("map.jinn", Path.Combine(AppContext.BaseDirectory, "map"), CoreWebView2HostResourceAccessKind.Deny);
            c.NavigationStarting += (_, a) => a.Cancel = !a.Uri.StartsWith("https://map.jinn/", StringComparison.Ordinal);
            c.NewWindowRequested += (_, a) => a.Handled = true;
            c.WebMessageReceived += (_, a) =>
            {
                using var j = JsonDocument.Parse(a.WebMessageAsJson);
                if (j.RootElement.TryGetProperty("ready", out JsonElement _)) { _mapReady = true; _mapSent = ""; Refresh(); }
                else if (j.RootElement.TryGetProperty("country", out var cc)) PickCountry(cc.GetString() ?? "");
            };
            c.Navigate("https://map.jinn/index.html");
        }
        catch (Exception e) when (e is WebView2RuntimeNotFoundException or System.Runtime.InteropServices.COMException or IOException or UnauthorizedAccessException)
        {
            Map.Visibility = Visibility.Collapsed; MapProblem.Visibility = Visibility.Visible;
            MapProblem.Text = "The map needs the Microsoft Edge WebView2 Runtime, which could not start. Everything else keeps working.\n\n" + e.Message;
        }
    }
    public bool MapReady => _mapReady;

    void SendMap(List<Flow> flows)
    {
        if (!_mapReady) return;
        var sel = List.SelectedItem as Row; var now = DateTime.UtcNow;
        var countries = flows.Where(f => f.Country is not ("" or "LAN") && (sel == null || sel.Has(f.App))).GroupBy(f => f.Country)
            .Select(g => new { cc = g.Key, @in = g.Sum(f => f.In), @out = g.Sum(f => f.Out), denied = g.Sum(f => f.Denied), hosts = g.Select(f => f.Host).Distinct().Count(), live = _range == 0 && g.Any(f => now - f.Last < TimeSpan.FromSeconds(6)) });
        var json = JsonSerializer.Serialize(new { home = Home, selected = _country, countries });
        if (json == _mapSent) return;
        _mapSent = json; Map.CoreWebView2.PostWebMessageAsJson(json);
    }

    void PickCountry(string cc)
    {
        _country = cc; CountryChip.Visibility = cc == "" ? Visibility.Collapsed : Visibility.Visible; CountryText.Text = "Only " + Ui.Country(cc); Refresh();
    }
    void ClearCountry(object s, RoutedEventArgs e) => PickCountry("");

    // ---- inspector ---------------------------------------------------------------------------

    void ShowInspector(List<Flow> flows)
    {
        var row = List.SelectedItem as Row; var p = Inspector.Children;
        if (row == null)
        {
            p.Clear(); _inspected = "";
            p.Add(Ui.Text("Overview", "H"));
            p.Add(Ui.Text(_range == 0 ? "Since Jinn Network started" : _range == 1 ? "Last 24 hours" : _range == 2 ? "Last 30 days" : "Last 12 months", "M", new(0, 2, 0, 12)));
            Fact("Downloaded", Ui.Bytes(flows.Sum(f => (double)f.In))); Fact("Uploaded", Ui.Bytes(flows.Sum(f => (double)f.Out)));
            Fact("Apps", flows.Select(f => Ui.App(f.App).Group).Distinct().Count().ToString()); Fact("Servers", flows.Select(f => f.Host).Distinct().Count().ToString()); Fact("Denied attempts", flows.Sum(f => f.Denied).ToString("N0"));
            Fact("Network", _e.NetworkName == "" ? "Not connected" : _e.NetworkName); if (_e.Config.ActiveProfile != "") Fact("Profile", _e.Config.ActiveProfile);
            p.Add(Ui.Text("Top countries", "Cap"));
            var top = flows.Where(f => f.Country is not ("" or "LAN")).GroupBy(f => f.Country).Select(g => (g.Key, B: g.Sum(f => (double)f.In + f.Out))).OrderByDescending(x => x.B).Take(6).ToList();
            foreach (var (cc, b) in top)
            {
                var d = new DockPanel { Margin = new(0, 3, 0, 0) }; var v = Ui.Text(Ui.Bytes(b), "M"); DockPanel.SetDock(v, Dock.Right); d.Children.Add(v); d.Children.Add(Ui.Text(Ui.Country(cc))); p.Add(d);
                p.Add(new Border { Height = 4, CornerRadius = new(2), Background = Ui.Brush("Accent"), HorizontalAlignment = HorizontalAlignment.Left, Width = Math.Max(3, 255 * b / Math.Max(1, top[0].B)), Margin = new(0, 4, 0, 5) });
            }
            if (top.Count == 0) p.Add(Ui.Text("None yet", "M"));
            return;
        }
        var look = Ui.App(row.App); var mine = flows.Where(f => row.Has(f.App) && (row.Host == null || f.Host == row.Host)).ToList();
        string sig = $"{row.Key}|{row.Apps.Length}|{look.Icon != null}|{mine.Sum(f => f.In + f.Out)}|{mine.Sum(f => f.Denied)}|{_range}";
        if (sig == _inspected) return;
        _inspected = sig; p.Clear();
        var head = new DockPanel(); head.Children.Add(new Image { Source = look.Icon, Width = 44, Height = 44, Margin = new(0, 0, 12, 0), VerticalAlignment = VerticalAlignment.Top });
        var ht = new StackPanel { VerticalAlignment = VerticalAlignment.Center }; ht.Children.Add(Ui.Text(row.Host ?? look.Info.Name, "", null, true)); ((TextBlock)ht.Children[0]).FontSize = 16; ((TextBlock)ht.Children[0]).FontWeight = FontWeights.SemiBold;
        ht.Children.Add(Ui.Text(row.Host != null ? "used by " + look.Info.Name : look.Info.Company, "M")); head.Children.Add(ht); p.Add(head);
        p.Add(Ui.Text(row.Apps.Length > 1 ? $"All {row.Apps.Length} copies of this app" : row.Host == null ? "All connections of this app" : "This app and this server", "Cap"));
        p.Add(Pair(() => Set(row, RuleAction.Allow), () => Set(row, RuleAction.Deny), row.AllowInk == Ui.Brush("Good"), row.DenyInk == Ui.Brush("Bad")));
        if (row.Host != null && Names.IsHostname(row.Host))
        {
            var dom = Names.Registrable(row.Host);
            p.Add(Ui.Button($"Deny {dom} for every app", () => _e.Put(new Rule { Action = RuleAction.Deny, Scope = Scope.Domain, Target = dom }), "", new(0, 8, 0, 0)));
        }
        p.Add(Ui.Text("Traffic", "Cap"));
        Fact("Downloaded", Ui.Bytes(mine.Sum(f => (double)f.In))); Fact("Uploaded", Ui.Bytes(mine.Sum(f => (double)f.Out))); Fact("Connections", mine.Sum(f => f.Conns).ToString("N0")); Fact("Denied attempts", mine.Sum(f => f.Denied).ToString("N0"));
        if (row.Host != null && mine.Count > 0)
        {
            var f = mine[0]; Fact("Location", Ui.Country(f.Country)); if (!f.Ip.Equals(System.Net.IPAddress.None)) Fact("Address", f.Ip.ToString()); if (f.Port != 0) Fact("Last used", Ui.Endpoint(f.Protocol, f.Port));
        }
        else
        {
            p.Add(Ui.Text("Program", "Cap")); p.Add(Ui.Text(Ui.SignerText(look.Info), "", new(0, 0, 0, 4), true));
            if (look.Info.Version != "") Fact("Version", look.Info.Version);
            foreach (var x in row.Apps.Take(8)) p.Add(Ui.Text(x, "M", new(0, 4, 0, 0), true));
            if (row.Apps.Length > 8) p.Add(Ui.Text($"and {row.Apps.Length - 8} more", "M", new(0, 4, 0, 0)));
        }
        p.Add(Ui.Text("Rules", "Cap"));
        var rules = _e.Rules().Where(r => r.App != "" && row.Apps.Any(x => r.App.Equals(x, StringComparison.OrdinalIgnoreCase) || r.Follows(x))).ToList();
        if (rules.Count == 0) p.Add(Ui.Text(_e.Config.Mode == Mode.Allow ? "No rules. Passive lets it connect until you deny it." : _e.Config.Mode == Mode.Ask ? "No rules. Blocked until you allow it." : "No rules. New connections are blocked.", "M", null, true));
        foreach (var r in rules.OrderByDescending(r => r.Rank).Take(12))
        {
            var d = new DockPanel { Margin = new(0, 3, 0, 3), ToolTip = Ui.Describe(r), Background = Brushes.Transparent }; d.Children.Add(new TextBlock { Text = r.Action == RuleAction.Allow ? "\uE73E" : "\uE711", Style = (Style)FindResource("G"), Foreground = Ui.Brush(r.Action == RuleAction.Allow ? "Good" : "Bad"), Margin = new(0, 0, 8, 0) }); d.Children.Add(Ui.Text((r.Action == RuleAction.Allow ? "Allow: " : "Deny: ") + Ui.Describe(r))); p.Add(d);
        }
        void Fact(string k, string v) { var d = new DockPanel { Margin = new(0, 2, 0, 2) }; d.Children.Add(Ui.Text(k, "M", new(0, 0, 12, 0))); var t = Ui.Text(v); t.HorizontalAlignment = HorizontalAlignment.Right; d.Children.Add(t); p.Add(d); }
    }
    static UIElement Pair(Action allow, Action deny, bool isAllowed, bool isDenied)
    {
        var g = new System.Windows.Controls.Primitives.UniformGrid { Rows = 1 };
        var a = Ui.Button(isAllowed ? "Allowed" : "Allow", allow, "", new(0, 0, 4, 0)); var d = Ui.Button(isDenied ? "Denied" : "Deny", deny, "", new(4, 0, 0, 0));
        if (isAllowed) a.Background = a.BorderBrush = new SolidColorBrush(Color.FromRgb(0x1E, 0x7A, 0x33));
        if (isDenied) d.Background = d.BorderBrush = new SolidColorBrush(Color.FromRgb(0xB2, 0x3C, 0x40));
        g.Children.Add(a); g.Children.Add(d); return g;
    }

    // ---- rules -------------------------------------------------------------------------------

    public sealed record RuleRow(Rule Rule)
    {
        readonly Ui.Look _l = Ui.AppNow(Rule.App);
        public bool On => Rule.Enabled; public bool CanEdit => !Rule.BuiltIn; public ImageSource? Icon => Rule.App == "" ? null : _l.Icon; public string App => _l.Info.Name;
        public string Action => Rule.Action.ToString(); public string Glyph => Rule.Action == RuleAction.Allow ? "\uE73E" : "\uE711"; public Brush Ink => Ui.Brush(Rule.Action == RuleAction.Allow ? "Good" : "Bad"); public string What => Ui.Describe(Rule);
        public string Note => string.Join(". ", new[]
        {
            Rule.BuiltIn ? "Built in" : "", Engine.SignerOk(Rule) ? "" : "Not applied: the publisher of this file has changed",
            Rule.Expires is { } x ? $"Ends {x.ToLocalTime():HH:mm}" : Rule.Session ? "Until Jinn Network closes" : "", string.IsNullOrEmpty(Rule.Profile) ? "" : "Profile " + Rule.Profile, Rule.Note,
        }.Where(s => s != ""));
    }

    void FillRules()
    {
        var all = _e.Rules(); RuleSides.Children.Clear();
        foreach (var (name, test) in Sides())
        {
            var n = name; var d = new DockPanel(); var c = Ui.Text(all.Count(test).ToString(), "M"); DockPanel.SetDock(c, Dock.Right); d.Children.Add(c); d.Children.Add(new TextBlock { Text = name });
            var b = new RadioButton { Style = (Style)FindResource("Side"), GroupName = "side", Content = d, IsChecked = name == _ruleSide }; b.Click += (_, _) => { _ruleSide = n; FillRules(); }; RuleSides.Children.Add(b);
        }
        var q = RuleSearch.Text.Trim(); var side = Sides().First(s => s.Item1 == _ruleSide).Item2;
        RuleList.ItemsSource = all.Where(side).Select(r => new RuleRow(r)).Where(r => q == "" || r.App.Contains(q, StringComparison.OrdinalIgnoreCase) || r.What.Contains(q, StringComparison.OrdinalIgnoreCase) || r.Note.Contains(q, StringComparison.OrdinalIgnoreCase))
            .OrderBy(r => r.Rule.BuiltIn).ThenBy(r => r.App, StringComparer.CurrentCultureIgnoreCase).ThenByDescending(r => r.Rule.Rank).ToList();
        RuleSelected(null, null);
    }
    static (string, Func<Rule, bool>)[] Sides() => [("All", _ => true), ("Allow", r => r.Action == RuleAction.Allow && !r.BuiltIn), ("Deny", r => r.Action == RuleAction.Deny), ("Temporary", r => r.Temporary), ("Any app", r => r.App == ""), ("Turned off", r => !r.Enabled), ("Built in", r => r.BuiltIn)];
    List<Rule> Picked() => RuleList.SelectedItems.Cast<RuleRow>().Where(r => r.CanEdit).Select(r => r.Rule).ToList();
    void RuleSelected(object? s, SelectionChangedEventArgs? e) { var p = Picked(); EditBtn.IsEnabled = p.Count == 1; DeleteBtn.IsEnabled = p.Count > 0; }
    void RuleFilterChanged(object s, TextChangedEventArgs e) => FillRules();
    void RuleToggle(object s, RoutedEventArgs e) { var r = ((RuleRow)((FrameworkElement)s).DataContext).Rule; bool on = !r.Enabled; _e.Update(c => { if (c.Rules.FirstOrDefault(x => x.Id == r.Id) is { } x) x.Enabled = on; }); }
    void RuleDouble(object s, MouseButtonEventArgs e) { if (Picked().Count == 1) EditRule(s, e); }
    void NewRule(object s, RoutedEventArgs e) => Edit(new Rule { App = (List.SelectedItem as Row)?.App ?? "", Action = RuleAction.Deny });
    void EditRule(object s, RoutedEventArgs e) => Edit(Picked()[0].Clone());
    void Edit(Rule r) { var w = new RuleEditor(r, _e.Config.Profiles.Select(p => p.Name)) { Owner = this }; if (w.ShowDialog() == true) _e.Put(r); }
    void DeleteRules(object s, RoutedEventArgs e) { var p = Picked(); if (p.Count == 1 || Ui.Choose(this, $"Delete {p.Count} rules?", "This cannot be undone.", "Cancel", "Delete rules") == 1) _e.Remove(p.Select(r => r.Id)); }

    void ExportRules(object s, RoutedEventArgs e)
    {
        var d = new Microsoft.Win32.SaveFileDialog { FileName = "Jinn rules.json", Filter = "Rules (*.json)|*.json" };
        if (d.ShowDialog(this) != true) return;
        try { File.WriteAllText(d.FileName, Store.ExportRules(_e.Rules())); } catch (Exception x) when (x is IOException or UnauthorizedAccessException) { Ui.Choose(this, "The rules were not exported", x.Message, "OK"); }
    }
    void ImportRules(object s, RoutedEventArgs e)
    {
        var d = new Microsoft.Win32.OpenFileDialog { Filter = "Rules (*.json)|*.json" };
        if (d.ShowDialog(this) != true) return;
        try
        {
            var rules = Store.ImportRules(File.ReadAllText(d.FileName)); int allow = rules.Count(r => r.Action == RuleAction.Allow);
            if (Ui.Choose(this, $"Import {rules.Count} rules?", $"{allow} allow and {rules.Count - allow} deny connections. Only import rules from someone you trust.", "Cancel", "Import rules") == 1) _e.Update(c => c.Rules.AddRange(rules));
        }
        catch (Exception x) when (x is IOException or UnauthorizedAccessException or JsonException or FormatException) { Ui.Choose(this, "Nothing was imported", x.Message, "OK"); }
    }

    // ---- blocklists --------------------------------------------------------------------------

    void FillLists()
    {
        var p = ListsPanel.Children; p.Clear();
        p.Add(Ui.Text("Blocklists", "H")); p.Add(Ui.Text("Stop every app from reaching known advertising, tracking or malware servers. Turning a list on downloads it from the address shown, then refreshes it daily. Lists are made by others and can contain mistakes.", "M", new(0, 4, 0, 16), true));
        foreach (var b in _e.Config.Blocklists.ToList())
        {
            var d = new DockPanel(); var t = new CheckBox { IsChecked = b.Enabled, VerticalAlignment = VerticalAlignment.Center, Margin = new(0, 0, 16, 0), ToolTip = "Use this list" }; d.Children.Add(t);
            t.Click += async (_, _) => { bool on = t.IsChecked == true; _e.Update(c => { if (c.Blocklists.FirstOrDefault(x => x.Id == b.Id) is { } x) x.Enabled = on; }); if (on) await UpdateList(b); };
            var side = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center }; DockPanel.SetDock(side, Dock.Right);
            if (b.Enabled) side.Children.Add(Ui.Button("Update now", async () => await UpdateList(b)));
            side.Children.Add(Ui.Button("Remove", () => { if (Ui.Choose(this, $"Remove {b.Name}?", "You can add it again later with its address.", "Cancel", "Remove list") == 1) _e.RemoveList(b.Id); }, "Quiet", new(6, 0, 0, 0)));
            d.Children.Add(side);
            var m = new StackPanel(); var n = Ui.Text(b.Name); n.FontWeight = FontWeights.SemiBold; n.FontSize = 14; m.Children.Add(n); if (b.About != "") m.Children.Add(Ui.Text(b.About, "", new(0, 2, 0, 0))); m.Children.Add(Ui.Text(b.Url, "M", new(0, 2, 0, 0)));
            if (b.Enabled) m.Children.Add(Ui.Text(b.Updated is { } u ? $"{b.Entries:N0} entries, updated {Ui.Ago(u)}" : b.Error == null ? "Downloading…" : "Not downloaded yet", "M", new(0, 2, 0, 0)));
            if (b.Error != null) { var x = Ui.Text("The last update failed: " + b.Error, "", new(0, 4, 0, 0), true); x.Foreground = Ui.Brush("Bad"); m.Children.Add(x); }
            d.Children.Add(m); p.Add(new Border { Style = (Style)FindResource("Card"), Child = d, Margin = new(0, 0, 0, 10) });
        }
        p.Add(Ui.Text("Add a list", "Cap")); var name = new TextBox { Tag = "Name", Width = 200 }; var url = new TextBox { Tag = "https:// address of a hosts, domain or IP list", Margin = new(8, 0, 8, 0) };
        var add = Ui.Button("Add list", () => { }, "Primary"); DockPanel.SetDock(add, Dock.Right);
        add.Click += async (_, _) => { if (name.Text.Trim() == "" || url.Text.Trim() == "") return; var b = new Blocklist { Name = name.Text.Trim(), Url = url.Text.Trim(), Enabled = true }; _e.Update(c => c.Blocklists.Add(b)); await UpdateList(b); };
        var r = new DockPanel(); r.Children.Add(add); r.Children.Add(name); r.Children.Add(url); p.Add(r);
    }
    async Task UpdateList(Blocklist b) { try { await _e.UpdateList(b.Id); } catch (EngineException x) { Ui.Choose(this, "The list was not updated", x.Message, "OK"); } }

    // ---- settings ----------------------------------------------------------------------------

    void FillSettings()
    {
        var p = SettingsPanel.Children; p.Clear(); var c = _e.Config;
        p.Add(Ui.Text("Settings", "H", new(0, 0, 0, 14)));
        var start = new CheckBox { Content = "Show the tray icon and alerts when I sign in", IsChecked = Startup.IsOn(), IsEnabled = Startup.Possible };
        start.Click += (_, _) => { if (Startup.Set(start.IsChecked == true) is { } err) Ui.Choose(this, "That setting could not be changed", err, "OK"); FillSettings(); };
        var note = new CheckBox { Content = "Show a notification when an app is denied", IsChecked = c.NotifyDenied, Margin = new(0, 12, 0, 0) }; note.Click += (_, _) => _e.Update(x => x.NotifyDenied = note.IsChecked == true);
        var g = new StackPanel(); g.Children.Add(start); if (!Startup.Possible) g.Children.Add(Ui.Text("Available once Jinn Network is installed in Program Files with install.ps1. There, other programs cannot swap the files that Windows starts with full rights.", "M", new(46, 2, 0, 0), true)); g.Children.Add(note);
        var bar = new CheckBox { Content = "Keep a taskbar button when the window is closed, not just the icon beside the clock", IsChecked = c.KeepTaskbarButton, Margin = new(0, 12, 0, 0) }; bar.Click += (_, _) => _e.Update(x => x.KeepTaskbarButton = bar.IsChecked == true); g.Children.Add(bar); Card("General", g);

        var pr = new StackPanel(); pr.Children.Add(Ui.Text("A rule can belong to a profile. It then only applies while that profile is on, for example at home or on public Wi-Fi.", "M", new(0, 0, 0, 10), true));
        foreach (var x in c.Profiles.ToList())
        {
            var d = new DockPanel { Margin = new(0, 0, 0, 8) }; var b = new StackPanel { Orientation = Orientation.Horizontal }; DockPanel.SetDock(b, Dock.Right);
            if (_e.NetworkName != "") { bool has = x.Networks.Contains(_e.NetworkName); b.Children.Add(Ui.Button(has ? $"Unlink {_e.NetworkName}" : $"Use on {_e.NetworkName}", () => _e.Update(z => { foreach (var o in z.Profiles) o.Networks.Remove(_e.NetworkName); if (!has && z.Profiles.FirstOrDefault(o => o.Name == x.Name) is { } me) { me.Networks.Add(_e.NetworkName); if (z.AutoProfile) z.ActiveProfile = x.Name; } }))); }
            b.Children.Add(Ui.Button("Delete", () => { int n = _e.Rules().Count(r => r.Profile == x.Name); if (Ui.Choose(this, $"Delete the profile {x.Name}?", n == 0 ? "No rules use it." : $"Its {n} rules are deleted too.", "Cancel", "Delete profile") == 1) _e.Update(z => { z.Profiles.RemoveAll(o => o.Name == x.Name); z.Rules.RemoveAll(r => r.Profile == x.Name); if (z.ActiveProfile == x.Name) z.ActiveProfile = ""; }); }, "Quiet", new(6, 0, 0, 0)));
            d.Children.Add(b); var t = new StackPanel(); t.Children.Add(Ui.Text(x.Name + (c.ActiveProfile == x.Name ? " (on)" : ""))); t.Children.Add(Ui.Text(x.Networks.Count == 0 ? "Switched on by hand" : "Switches on with " + string.Join(", ", x.Networks), "M")); d.Children.Add(t); pr.Children.Add(d);
        }
        var nm = new TextBox { Tag = "New profile name", Width = 220 }; var ar = new StackPanel { Orientation = Orientation.Horizontal }; ar.Children.Add(nm); ar.Children.Add(Ui.Button("Add profile", () => { var n = nm.Text.Trim(); if (n != "" && !c.Profiles.Any(x => x.Name == n)) _e.Update(z => z.Profiles.Add(new() { Name = n })); }, "", new(8, 0, 0, 0))); pr.Children.Add(ar);
        var auto = new CheckBox { Content = "Switch profiles automatically by network", IsChecked = c.AutoProfile, Margin = new(0, 12, 0, 0) }; auto.Click += (_, _) => _e.Update(x => x.AutoProfile = auto.IsChecked == true); pr.Children.Add(auto); Card("Profiles", pr);

        var h = new StackPanel(); h.Children.Add(Ui.Text("Traffic totals per app and server are kept for 12 months, on this PC only.", "M", new(0, 0, 0, 10), true));
        var cl = Ui.Button("Clear history", () => { if (Ui.Choose(this, "Clear all traffic history?", "Rules and settings stay. This cannot be undone.", "Cancel", "Clear history") == 1) { _e.ClearHistory(); _historyAt = default; } }); cl.HorizontalAlignment = HorizontalAlignment.Left; h.Children.Add(cl); Card("History", h);

        var k = new StackPanel();
        foreach (var s in new[] { _e.IsService ? "Protection runs as a Windows service, from start-up and also while this window is closed. In Active, apps without a rule stay blocked until you open Jinn Network and decide." : "Protection runs while Jinn Network is open or in the tray. Quitting removes every filter. Install it to keep protection on all the time.", "A blocked app is refused at once rather than paused, so after you allow it the app may need to try again.", "Windows filters by address. Rules for a name apply once Windows has looked that name up, and apps with their own encrypted DNS can hide names.", "Ask and Deny apply to outgoing connections. Windows Firewall still guards incoming ones." }) k.Children.Add(Ui.Text(s, "M", new(0, 0, 0, 6), true));
        Card("Good to know", k);
        var ab = new StackPanel(); ab.Children.Add(Ui.Text($"Jinn Network {typeof(Engine).Assembly.GetName().Version!.ToString(3)}, {_e.FilterCount} filters active")); ab.Children.Add(Ui.Text("Map: Leaflet (BSD 2-Clause). Country shapes: Natural Earth. IP Geolocation by DB-IP, https://db-ip.com (CC BY 4.0). Locations are by country and approximate.", "M", new(0, 4, 0, 0), true)); Card("About", ab);
        void Card(string title, UIElement body) { var s = new StackPanel(); var t = Ui.Text(title, "", new(0, 0, 0, 12)); t.FontWeight = FontWeights.SemiBold; t.FontSize = 14; s.Children.Add(t); s.Children.Add(body); p.Add(new Border { Style = (Style)FindResource("Card"), Child = s, Margin = new(0, 0, 0, 12) }); }
    }
}
