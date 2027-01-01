using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;
using Jinn.Core;

namespace Jinn.App;

public partial class AlertWindow : Window
{
    readonly IEngine _e; readonly List<Rule> _choices = [];
    public Ask Ask { get; }
    /// <summary>Closed with "Decide later": the app stays blocked and is asked about again when it next tries.</summary>
    public bool Later { get; private set; }
    public AlertWindow(IEngine e, Ask a, int waiting)
    {
        _e = e; Ask = a; InitializeComponent();
        var l = Ui.AppNow(a.App); Ico.Source = l.Icon; AppName.Text = l.Info.Name; Host.Text = a.Host;
        Detail.Text = $"{Ui.Endpoint(a.Protocol, a.Port)}, {Ui.Country(a.Country)}" + (a.HasName ? $", {a.Ip}" : "");
        Signer.Text = Ui.SignerText(l.Info); if (l.Info.Signer == null && a.App != AppPaths.System && !a.App.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase)) Signer.Foreground = Ui.Brush("Warn");
        PathText.Text = a.App; PathText.ToolTip = a.App;
        void Option(string text, Scope s, string target, int port = 0, int proto = 0)
        {
            _choices.Add(new Rule { App = a.App, Scope = s, Target = target, Port = port, Protocol = proto });
            Scopes.Children.Add(new RadioButton { Style = (Style)FindResource("Opt"), Content = text, GroupName = "scope" });
        }
        Option("Any server", Scope.AnyServer, "");
        if (a.HasName)
        {
            var d = Names.Registrable(a.Host);
            if (d != a.Host) Option($"Only {d} and its subdomains", Scope.Domain, d);
            Option($"Only {a.Host}", Scope.Host, a.Host);
        }
        else Option($"Only {a.Ip}", Scope.Address, a.Ip.ToString());
        if (a.Port != 0) Option($"Any server, but only {Ui.Endpoint(a.Protocol, a.Port)}", Scope.AnyServer, "", a.Port, a.Protocol is 6 or 17 ? a.Protocol : 0);
        ((RadioButton)Scopes.Children[0]).IsChecked = true; // the plain Allow and Deny are about the whole app
        Foot.Text = waiting > 0 ? $"Blocked until you decide. {waiting} more waiting." : "Blocked until you decide.";
        // A window that appears under a moving mouse must not be answered by accident.
        AllowBtn.IsEnabled = DenyBtn.IsEnabled = false;
        var t = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(600) }; t.Tick += (_, _) => { t.Stop(); AllowBtn.IsEnabled = DenyBtn.IsEnabled = true; }; t.Start();
        Loaded += (_, _) => { Place(); System.Media.SystemSounds.Asterisk.Play(); }; SizeChanged += (_, _) => Place();
    }
    /// <summary>Above the clock, where Windows shows its own notifications.</summary>
    void Place() { var w = SystemParameters.WorkArea; Left = w.Right - ActualWidth - 4; Top = w.Bottom - ActualHeight - 4; }
    public void ShowOptions(bool on) { More.Visibility = on ? Visibility.Visible : Visibility.Collapsed; MoreBtn.Content = on ? "Fewer options" : "Options"; }
    void MoreClick(object s, RoutedEventArgs e) => ShowOptions(More.Visibility != Visibility.Visible);
    void Answer(RuleAction action)
    {
        int i = Scopes.Children.Cast<RadioButton>().ToList().FindIndex(r => r.IsChecked == true); var r = _choices[i]; r.Action = action;
        switch (Duration.SelectedIndex) { case 1: r.Expires = DateTime.UtcNow.AddMinutes(5); break; case 2: r.Expires = DateTime.UtcNow.AddHours(1); break; case 3: r.Session = true; break; }
        _e.Put(r); Close();
    }
    void AllowClick(object s, RoutedEventArgs e) => Answer(RuleAction.Allow);
    void DenyClick(object s, RoutedEventArgs e) => Answer(RuleAction.Deny);
    void LaterClick(object s, RoutedEventArgs e) { Later = true; Close(); }
    void Drag(object s, MouseButtonEventArgs e) { if (e.ButtonState == MouseButtonState.Pressed) DragMove(); }
}

public partial class RuleEditor : Window
{
    readonly Rule _r;
    public RuleEditor(Rule r, IEnumerable<string> profiles)
    {
        _r = r; InitializeComponent(); Ui.Dark(this);
        AppBox.Text = r.App; (r.Action == RuleAction.Allow ? AAllow : ADeny).IsChecked = true; TargetBox.Text = r.Target; ScopeBox.SelectedIndex = (int)r.Scope;
        PortBox.Text = r.Port == 0 ? "" : r.Port.ToString(); ProtoBox.SelectedIndex = r.Protocol == 6 ? 1 : r.Protocol == 17 ? 2 : 0; DirBox.SelectedIndex = (int)r.Direction; NoteBox.Text = r.Note;
        foreach (var s in new[] { "Forever", "5 minutes", "1 hour", "Until Jinn closes" }) LastBox.Items.Add(new ComboBoxItem { Content = s });
        if (r.Expires is { } x) LastBox.Items.Add(new ComboBoxItem { Content = $"Until {x.ToLocalTime():HH:mm}" });
        LastBox.SelectedIndex = r.Expires != null ? 4 : r.Session ? 3 : 0;
        ProfBox.Items.Add(new ComboBoxItem { Content = "Every profile" }); foreach (var p in profiles) ProfBox.Items.Add(new ComboBoxItem { Content = p });
        ProfBox.SelectedIndex = string.IsNullOrEmpty(r.Profile) ? 0 : Math.Max(0, ProfBox.Items.Cast<ComboBoxItem>().ToList().FindIndex(i => (string)i.Content == r.Profile));
    }
    void ScopeChanged(object s, SelectionChangedEventArgs e)
    {
        TargetBox.IsEnabled = ScopeBox.SelectedIndex >= 2; TargetBox.Tag = ScopeBox.SelectedIndex switch { 2 => "203.0.113.5 or 203.0.113.0/24", 3 => "example.com", 4 => "www.example.com", _ => "" };
        if (!TargetBox.IsEnabled) TargetBox.Text = "";
    }
    void Browse(object s, RoutedEventArgs e) { var d = new Microsoft.Win32.OpenFileDialog { Filter = "Programs (*.exe)|*.exe" }; if (d.ShowDialog(this) == true) AppBox.Text = d.FileName; }
    void Save(object s, RoutedEventArgs e)
    {
        var app = AppBox.Text.Trim().Trim('"'); int port = 0; string? err = null;
        if (app != "" && app != AppPaths.System && !File.Exists(app)) err = "That program file does not exist.";
        else if (PortBox.Text.Trim() != "" && !int.TryParse(PortBox.Text.Trim(), out port)) err = "Port must be a number.";
        var t = _r.Clone(); t.App = app; t.Action = AAllow.IsChecked == true ? RuleAction.Allow : RuleAction.Deny; t.Scope = (Scope)ScopeBox.SelectedIndex; t.Target = TargetBox.Text.Trim(); t.Port = port;
        t.Protocol = ProtoBox.SelectedIndex == 1 ? 6 : ProtoBox.SelectedIndex == 2 ? 17 : 0; t.Direction = (Direction)DirBox.SelectedIndex; t.Note = NoteBox.Text.Trim();
        if (LastBox.SelectedIndex != 4) { t.Expires = LastBox.SelectedIndex == 1 ? DateTime.UtcNow.AddMinutes(5) : LastBox.SelectedIndex == 2 ? DateTime.UtcNow.AddHours(1) : null; t.Session = LastBox.SelectedIndex == 3; }
        t.Profile = ProfBox.SelectedIndex <= 0 ? null : (string)((ComboBoxItem)ProfBox.SelectedItem).Content;
        err ??= t.Problem();
        if (err != null) { Err.Text = err; Err.Visibility = Visibility.Visible; return; }
        (_r.App, _r.Action, _r.Scope, _r.Target, _r.Port, _r.Protocol, _r.Direction, _r.Note, _r.Expires, _r.Session, _r.Profile) = (t.App, t.Action, t.Scope, t.Target, t.Port, t.Protocol, t.Direction, t.Note, t.Expires, t.Session, t.Profile);
        DialogResult = true;
    }
}

public partial class ControlCenter : Window
{
    readonly IEngine _e; readonly Action _open; bool _fill;
    public ControlCenter(IEngine e, Action open)
    {
        _e = e; _open = open; InitializeComponent();
        _e.Second += Later; _e.Changed += Later; Closed += (_, _) => { _e.Second -= Later; _e.Changed -= Later; };
        Loaded += (_, _) => Place(); SizeChanged += (_, _) => Place(); Show2();
    }
    void Place() { var w = SystemParameters.WorkArea; Left = w.Right - ActualWidth - 4; Top = w.Bottom - ActualHeight - 4; }
    void Later() => Dispatcher.BeginInvoke(Show2);
    void Show2()
    {
        _fill = true;
        (_e.Config.Mode switch { Mode.Allow => MAllow, Mode.Ask => MAsk, _ => MDeny }).IsChecked = true;
        var d = _e.Recent()[^120..].Select(x => ((double)x.In, (double)x.Out)).ToArray(); Chart.Show(d, false, "/s", i => $"{d.Length - 1 - i} s ago"); DownT.Text = "Down " + Ui.Rate(d[^1].Item1); UpT.Text = "Up " + Ui.Rate(d[^1].Item2);
        ProfileRow.Visibility = _e.Config.Profiles.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        if (!ProfileBox.IsDropDownOpen) { ProfileBox.Items.Clear(); ProfileBox.Items.Add(new ComboBoxItem { Content = "No profile", Tag = "" }); foreach (var p in _e.Config.Profiles) ProfileBox.Items.Add(new ComboBoxItem { Content = p.Name, Tag = p.Name }); ProfileBox.SelectedIndex = 1 + _e.Config.Profiles.FindIndex(p => p.Name == _e.Config.ActiveProfile); }
        DeniedPanel.Children.Clear();
        foreach (var f in _e.Flows().Where(f => f.Denied > 0).OrderByDescending(f => f.LastDenied).Take(4))
        {
            var l = Ui.App(f.App); var r = new DockPanel { Margin = new(0, 3, 0, 3) };
            var b = Ui.Button("Allow 5 min", () => _e.Put(new Rule { App = f.App, Action = RuleAction.Allow, Scope = System.Net.IPAddress.TryParse(f.Host, out _) ? Scope.Address : Scope.Host, Target = f.Host, Expires = DateTime.UtcNow.AddMinutes(5), Note = "From recently denied" })); b.Padding = new(8, 3, 8, 3); DockPanel.SetDock(b, Dock.Right); r.Children.Add(b);
            r.Children.Add(new Image { Source = l.Icon, Width = 20, Height = 20, Margin = new(0, 0, 9, 0) }); var t = new StackPanel(); t.Children.Add(Ui.Text(l.Info.Name)); t.Children.Add(Ui.Text(f.Host, "M")); r.Children.Add(t); DeniedPanel.Children.Add(r);
        }
        if (DeniedPanel.Children.Count == 0) DeniedPanel.Children.Add(Ui.Text("Nothing has been denied.", "M"));
        PauseBtn.Content = _e.Paused ? "Resume the firewall" : "Pause the firewall for 5 minutes";
        _fill = false;
    }
    void ModeClick(object s, RoutedEventArgs e) { var m = s == MAllow ? Mode.Allow : s == MAsk ? Mode.Ask : Mode.Deny; Close(); MainWindow.ChangeMode(_e, null, m); }
    void ProfileChanged(object s, SelectionChangedEventArgs e) { if (!_fill && ProfileBox.SelectedItem is ComboBoxItem { Tag: string p }) _e.Update(c => c.ActiveProfile = p); }
    void PauseClick(object s, RoutedEventArgs e) { if (_e.Paused) _e.Resume(); else _e.Pause(TimeSpan.FromMinutes(5)); }
    void Open(object s, RoutedEventArgs e) { Close(); _open(); }
    bool _closing; protected override void OnClosing(System.ComponentModel.CancelEventArgs e) { _closing = true; base.OnClosing(e); }
    public bool Stay; void Away(object? s, EventArgs e) { if (!_closing && !Stay) Close(); }
}

/// <summary>Starting with Windows, through a scheduled task because the firewall needs administrator rights.</summary>
public static class Startup
{
    const string Task = "Jinn Network";
    /// <summary>Only from Program Files: elsewhere any program could replace the file that Windows then runs with full rights.</summary>
    public static bool Possible => Environment.ProcessPath!.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) + "\\", StringComparison.OrdinalIgnoreCase);
    public static bool IsOn() => Run("/Query", "/TN", Task).Code == 0;
    public static string? Set(bool on)
    {
        if (on && !Possible) return "Install Jinn Network in Program Files first.";
        if (!on) { var d = Run("/Delete", "/F", "/TN", Task); return d.Code == 0 ? null : d.Text; }
        // Described in full, because the short form would stop the app on battery power and after three days.
        var xml = $"""
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
              <Principals><Principal id="A"><GroupId>S-1-5-32-544</GroupId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
              <Settings><MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings>
              <Actions Context="A"><Exec><Command>{System.Security.SecurityElement.Escape(Environment.ProcessPath)}</Command><Arguments>--tray</Arguments></Exec></Actions>
            </Task>
            """;
        var file = Path.Combine(Path.GetDirectoryName(Environment.ProcessPath)!, "startup-task.xml"); // only administrators can write here
        File.WriteAllText(file, xml, System.Text.Encoding.Unicode);
        var (code, text) = Run("/Create", "/F", "/TN", Task, "/XML", file); File.Delete(file);
        return code == 0 ? null : text;
    }
    static (int Code, string Text) Run(params string[] args)
    {
        using var p = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "schtasks.exe"), args) { CreateNoWindow = true, RedirectStandardError = true, RedirectStandardOutput = true, UseShellExecute = false })!;
        p.OutputDataReceived += (_, _) => { }; p.BeginOutputReadLine(); var err = p.StandardError.ReadToEnd(); p.WaitForExit(); return (p.ExitCode, err.Trim());
    }
}
