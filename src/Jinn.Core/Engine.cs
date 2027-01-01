using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading.Channels;

namespace Jinn.Core;

/// <summary>A connection that was stopped and needs a decision.</summary>
public sealed record Ask(string App, string Host, bool HasName, IPAddress Ip, int Port, int Protocol, string Country);

public sealed class EngineOptions
{
    public string Dir = Store.DefaultDir;
    public bool Protect = true, Enforce = true, Watch = true;
    /// <summary>Tests only: unknown connections are stopped for this one program instead of for all.</summary>
    public string? LimitDefaultTo;
    public string Suffix = "";
    /// <summary>Demo only: shown instead of the real network.</summary>
    public string? Network;
}

public sealed class Engine : IEngine
{
    readonly EngineOptions _o; readonly Lock _gate = new();
    readonly Timer _second; readonly AutoResetEvent _dirty = new(false); readonly Thread _applier; volatile bool _stop;
    readonly ConcurrentDictionary<string, DateTime> _asked = new();
    readonly ConcurrentDictionary<string, bool> _seen = new(StringComparer.OrdinalIgnoreCase); // programs that have run
    volatile HashSet<string> _followed = new(StringComparer.OrdinalIgnoreCase); // those held by a rule for another copy
    Wfp? _wfp; Monitor? _monitor; int _ticks; DateTime _paused = DateTime.MinValue; string _network = "";
    long _rev = 1; // changes with every saved change, so an interface with an old copy cannot overwrite a newer one
    readonly Channel<Notice> _notices = Channel.CreateBounded<Notice>(new BoundedChannelOptions(100) { FullMode = BoundedChannelFullMode.DropOldest });
    public static Stream GeoData() => typeof(Engine).Assembly.GetManifestResourceStream("geo")!;
    public bool IsService => false;
    public bool WantTraffic { set { } }
    public Config Config { get; }
    public Store Store { get; }
    public DnsMap Dns { get; } = new();
    public Geo Geo { get; }
    public Traffic Traffic { get; }
    public ListManager Lists { get; }
    public string? FirewallProblem { get; private set; }
    public string? Problem => FirewallProblem ?? _monitor?.Problem;
    public string NetworkName => _network;
    public int FilterCount => _wfp?.FilterCount ?? 0;
    public DateTime PausedUntil => _paused;
    public bool Paused => _paused > DateTime.UtcNow;

    /// <summary>Raised on a worker thread.</summary>
    public event Action<Ask>? AskUser;
    public event Action<Drop>? Denied;
    public event Action? Changed;
    public event Action? Second;

    public Engine(Stream geo, EngineOptions? options = null)
    {
        _o = options ?? new();
        Store = new Store(_o.Dir, _o.Protect);
        Config = Store.Load();
        Geo = new Geo(geo);
        Traffic = new Traffic(Dns, Geo);
        Lists = new ListManager(Store);
        if (Config.Blocklists.Count == 0) Config.Blocklists = ListManager.Presets();
        RuleSet.Tidy(Config.Rules);
        Config.Rules.InsertRange(0, BuiltIns());
        Lists.Load(Config.Blocklists);
        if (_o.Enforce)
            try { _wfp = new Wfp(); _wfp.Dropped += OnDrop; }
            catch (Exception e) { FirewallProblem = e.Message; }
        Dns.Learned += OnLearned;
        if (_o.Watch) { _monitor = new Monitor(Traffic, Dns); _monitor.Started += OnStarted; _monitor.Start(_o.Suffix); }
        foreach (var p in System.Diagnostics.Process.GetProcesses()) using (p) if (AppPaths.OfProcess(p.Id) is { } path) _seen.TryAdd(path, true);
        _applier = new Thread(ApplyLoop) { IsBackground = true, Name = "jinn-apply" };
        _applier.Start();
        _dirty.Set();
        _second = new Timer(_ => OnSecond(), null, 1000, 1000);
        ThreadPool.QueueUserWorkItem(_ => ResolveHostRules());
    }

    static List<Rule> BuiltIns()
    {
        var sys = Environment.SystemDirectory;
        Rule R(string app, string note, int port = 0, int proto = 0, Scope s = Scope.AnyServer) =>
            new() { App = app, Action = RuleAction.Allow, BuiltIn = true, Note = note, Port = port, Protocol = proto, Scope = s, Created = DateTime.MinValue };
        return
        [
            R(Path.Combine(sys, "svchost.exe"), "Windows services: DNS, time, Windows Update"),
            R(AppPaths.System, "Windows kernel: file sharing and VPN"),
            R(Path.Combine(sys, "lsass.exe"), "Windows sign-in"),
            R(Environment.ProcessPath ?? "", "Jinn Network: downloads the blocklists you turn on"),
            R("", "Name lookups inside your network", 53, 0, Scope.LocalNetwork),
        ];
    }

    // ---- rules -------------------------------------------------------------------------------

    public List<Rule> Rules() { lock (_gate) return [.. Config.Rules]; }
    List<Rule> Active()
    {
        lock (_gate) return RuleSet.Active(Config);
    }

    /// <summary>An allow rule is ignored if the program file is now signed by someone else, or by nobody.</summary>
    public static bool SignerOk(Rule r) => r.Action == RuleAction.Deny || r.Signer == null || r.App == "" || !File.Exists(r.App) || Apps.Get(r.App).Signer == r.Signer;

    public void Put(Rule r)
    {
        if (r.Problem() is { } p) throw new ArgumentException(p);
        r.Target = r.Target.Trim().ToLowerInvariant();
        if (r.App != "" && !r.BuiltIn && Apps.Known(r.App) is { } i) (r.Signer, r.Name) = (i.Signer, i.Name);
        lock (_gate)
        {
            // A new answer for exactly the same connection replaces the old one.
            Config.Rules.RemoveAll(x => x.Id == r.Id || !x.BuiltIn && x.App.Equals(r.App, StringComparison.OrdinalIgnoreCase) && x.Scope == r.Scope && x.Target == r.Target
                && x.Port == r.Port && x.Protocol == r.Protocol && x.Direction == r.Direction && x.Profile == r.Profile && (x.Temporary || !r.Temporary));
            Config.Rules.Add(r); RuleSet.Tidy(Config.Rules);
        }
        Commit();
        if (r.Scope == Scope.Host) ThreadPool.QueueUserWorkItem(_ => Resolve(r.Target));
    }

    public void Remove(IEnumerable<Guid> ids) { var s = ids.ToHashSet(); lock (_gate) Config.Rules.RemoveAll(r => s.Contains(r.Id) && !r.BuiltIn); Commit(); }

    public void Update(Action<Config> change) { lock (_gate) change(Config); Commit(); }

    void Commit() { lock (_gate) { _rev++; Store.Save(Config); } _asked.Clear(); _dirty.Set(); Changed?.Invoke(); }

    public void Pause(TimeSpan t) { _paused = DateTime.UtcNow + t; _dirty.Set(); Changed?.Invoke(); }
    public void Resume() { _paused = DateTime.MinValue; _dirty.Set(); Changed?.Invoke(); }

    public Rule? Decide(string app, IReadOnlyCollection<string> hosts, IPAddress ip, int port, int proto) => RuleSet.Decide(Active(), app, hosts, ip, port, proto);

    /// <summary>The rule covering a whole app, used for the switch beside its name.</summary>
    public Rule? WholeApp(string app)
    {
        lock (_gate) return RuleSet.WholeApp(Config, app);
    }

    /// <summary>Changes mode. Going to Ask or Deny can first allow the apps seen so far, so nothing in use is cut off.</summary>
    public void SetMode(Mode m, bool allowSeen)
    {
        if (allowSeen)
        {
            var apps = Traffic.Snapshot().Where(f => f.Conns > 0).Select(f => f.App).Concat(Store.Totals(0).Where(u => u.Conns > 0).Select(u => u.App))
                .Distinct(StringComparer.OrdinalIgnoreCase).Where(File.Exists).ToList();
            lock (_gate)
                foreach (var a in apps.Where(a => !Config.Rules.Any(r => r.App.Equals(a, StringComparison.OrdinalIgnoreCase) && r.Scope == Scope.AnyServer)))
                    Config.Rules.Add(new Rule { App = a, Action = RuleAction.Allow, Signer = Apps.Get(a).Signer, Name = Apps.Get(a).Name, Note = "Already in use when Active or Deny was turned on" });
        }
        Update(c => c.Mode = m);
    }

    // ---- enforcement -------------------------------------------------------------------------

    void ApplyLoop()
    {
        while (!_stop)
        {
            _dirty.WaitOne();
            if (_stop) return;
            Thread.Sleep(30); // gather bursts of changes
            try { _wfp?.Apply(BuildFilters()); if (_wfp != null) FirewallProblem = null; }
            catch (Exception e)
            {
                FirewallProblem = "The firewall could not be updated: " + e.Message; Changed?.Invoke();
                for (int i = 0; i < 50 && !_stop; i++) Thread.Sleep(100);
                _dirty.Set(); // try again
            }
        }
    }

    public List<FilterSpec> BuildFilters()
    {
        var list = new List<FilterSpec>();
        if (Paused) return list;
        foreach (var v6 in new[] { false, true }) list.Add(new() { V6 = v6, Loopback = true, Rank = 1 << 20 });
        var names = Dns.Snapshot();

        var active = Active(); var followed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in active) AddRule(r, r.App);
        foreach (var app in _seen.Keys)
        {
            if (!File.Exists(app)) { if (app != AppPaths.System) _seen.TryRemove(app, out _); continue; }
            foreach (var r in RuleSet.Followed(active, app)) { AddRule(r, app); followed.Add(app); }
        }
        _followed = followed;

        void AddRule(Rule r, string app)
        {
            IEnumerable<IpRange>? ranges = r.Scope switch
            {
                Scope.AnyServer => null,
                Scope.LocalNetwork => IpRange.Local,
                Scope.Address => IpRange.TryParse(r.Target, out var x) ? [x] : [],
                _ => names.Where(n => n.Hosts.Any(r.MatchesHost)).Select(n => IpRange.Of(n.Ip)),
            };
            Emit(ranges, app, r.Port, r.Protocol, r.Rank, r.Action == RuleAction.Deny, r.Direction);
        }

        var lists = ActiveLists();
        if (lists.Count > 0)
        {
            // Many sites can share one address. Only block it if every name we know for it is listed.
            var bad = names.Where(n => n.Hosts.All(h => lists.Any(l => l.Blocks(h)))).Select(n => IpRange.Of(n.Ip));
            foreach (var c in bad.Chunk(1000)) Emit(c, "", 0, 0, Rule.RankOf(3, false, false, false, true), true, Direction.Outgoing);
            foreach (var c in lists.SelectMany(l => l.Ranges).Distinct().Chunk(1000)) Emit(c, "", 0, 0, Rule.RankOf(2, false, false, false, true), true, Direction.Both);
        }

        if (Config.Mode != Mode.Allow)
            foreach (var v6 in new[] { false, true }) list.Add(new() { App = _o.LimitDefaultTo ?? "", V6 = v6, Block = true, Rank = 0 });
        return list;

        void Emit(IEnumerable<IpRange>? ranges, string app, int port, int proto, int rank, bool block, Direction dir)
        {
            var all = ranges?.ToArray();
            foreach (var v6 in new[] { false, true })
            {
                var mine = all?.Where(a => a.V6 == v6).OrderBy(a => a.From).ToArray();
                if (mine is { Length: 0 }) continue;
                foreach (var inc in new[] { false, true })
                    if (dir == Direction.Both || dir == Direction.Incoming == inc)
                        list.Add(new() { App = app, Ranges = mine, Port = port, Protocol = proto, Rank = rank, Block = block, V6 = v6, Incoming = inc });
            }
        }
    }

    List<ListContent> ActiveLists() { lock (_gate) return Lists.Active(Config.Blocklists); }

    void OnLearned(string host)
    {
        bool matters; lock (_gate) matters = Config.Rules.Any(r => r.MatchesHost(host));
        if (matters || ActiveLists().Count > 0) _dirty.Set();
    }

    void ResolveHostRules() { foreach (var h in Rules().Where(r => r is { Enabled: true, Scope: Scope.Host }).Select(r => r.Target).Distinct()) Resolve(h); }
    void Resolve(string host)
    {
        try { Dns.Add(host, System.Net.Dns.GetHostAddresses(host)); } catch (Exception e) when (e is System.Net.Sockets.SocketException or ArgumentException) { }
    }

    async void OnDrop(Drop d)
    {
        try
        {
            Traffic.Deny(d.App, d.Remote, d.Port, d.Protocol); _seen.TryAdd(d.App, true);
            Denied?.Invoke(d);
            if (Config.NotifyDenied && Config.Mode != Mode.Ask) _notices.Writer.TryWrite(new(null, d.App, Dns.HostsOf(d.Remote).FirstOrDefault() ?? d.Remote.ToString(), DateTime.UtcNow));
            if (Config.Mode != Mode.Ask || Paused) return;
            await Task.Delay(500).ConfigureAwait(false); // the name of the server may still be on its way
            var hosts = Dns.HostsOf(d.Remote);
            if (Decide(d.App, hosts, d.Remote, d.Port, d.Protocol) is { } known) { if (known.Action == RuleAction.Allow) _dirty.Set(); return; }
            if (ActiveLists().Any(l => hosts.Any(l.Blocks) || l.Ranges.Any(r => r.Contains(d.Remote)))) return;
            var host = hosts.FirstOrDefault() ?? d.Remote.ToString();
            var now = DateTime.UtcNow; bool first = false;
            _asked.AddOrUpdate($"{d.App}|{host}|{d.Port}".ToLowerInvariant(), _ => { first = true; return now; }, (_, t) => { first = now - t > TimeSpan.FromMinutes(1); return first ? now : t; });
            if (!first) return;
            var ask = new Ask(d.App, host, hosts.Count > 0, d.Remote, d.Port, d.Protocol, Geo.Country(d.Remote));
            AskUser?.Invoke(ask); _notices.Writer.TryWrite(new(ask, null, null, DateTime.UtcNow));
        }
        catch (Exception e) { FirewallProblem = e.Message; }
    }

    /// <summary>A program started. If a rule for another copy of it applies, add filters for this path at once.</summary>
    void OnStarted(string app)
    {
        _seen.TryAdd(app, true);
        bool temp = app.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase);
        var file = Path.GetFileName(app);
        bool maybe; lock (_gate) maybe = Config.Rules.Any(r => r.Signer != null && !r.BuiltIn && Path.GetFileName(r.App).Equals(file, StringComparison.OrdinalIgnoreCase));
        if (!maybe && !temp) return;
        ThreadPool.QueueUserWorkItem(_ =>
        {
            try
            {
                if (temp) Apps.Get(app); // remembered, so a rule can still be made once the file is deleted
                if (RuleSet.Followed(Active(), app).Any() != _followed.Contains(app)) _dirty.Set();
            }
            catch (Exception e) { FirewallProblem = e.Message; }
        });
    }

    // ---- for the interface -------------------------------------------------------------------

    public List<Flow> Flows() => Traffic.Snapshot();
    public (long In, long Out)[] Recent() => Traffic.Recent();
    public List<Usage> Totals(long fromHour) { SaveHistory(); return Store.Totals(fromHour); }
    public List<(long Hour, long In, long Out)> Hours(long fromHour, string? app) => Store.Hours(fromHour, app);
    public void ClearHistory() => Store.ClearHistory();

    public async Task UpdateList(Guid id)
    {
        Blocklist? b; lock (_gate) b = Config.Blocklists.FirstOrDefault(x => x.Id == id);
        if (b == null) return;
        await Lists.Update(b).ConfigureAwait(false);
        Update(c => { if (c.Blocklists.FirstOrDefault(x => x.Id == id) is { } now && now != b) (now.Updated, now.Entries, now.Error) = (b.Updated, b.Entries, b.Error); });
    }
    public void RemoveList(Guid id) => Update(c => { if (c.Blocklists.FirstOrDefault(x => x.Id == id) is { } b) { Lists.Remove(b); c.Blocklists.Remove(b); } });

    /// <summary>Waits for the next notice, or returns null when cancelled. Ones nobody saw in time are dropped; the app will ask again when it retries.</summary>
    public async Task<Notice?> NextNotice(CancellationToken ct)
    {
        try
        {
            while (true) { var n = await _notices.Reader.ReadAsync(ct).ConfigureAwait(false); if (DateTime.UtcNow - n.At < TimeSpan.FromMinutes(1)) return n; }
        }
        catch (OperationCanceledException) { return null; }
    }
    internal void PutBack(Notice n) => _notices.Writer.TryWrite(n);

    internal Wire.State ReadState(long knownRev, bool traffic)
    {
        var s = new Wire.State { Problem = Problem, Network = _network, Filters = FilterCount, PausedUntil = _paused, Flows = traffic ? Flows() : null, Recent = traffic ? Recent() : null };
        lock (_gate) { s.Rev = _rev; if (knownRev != _rev) s.Config = JsonSerializer.Deserialize<Config>(JsonSerializer.Serialize(Config)); }
        return s;
    }

    /// <summary>Takes over an edited copy of the settings, unless they have changed since that copy was made.</summary>
    internal bool Replace(long rev, Config n)
    {
        foreach (var r in n.Rules) if (r.Problem() is { } p) throw new ArgumentException(p);
        lock (_gate)
        {
            if (rev != _rev) return false;
            (Config.Mode, Config.ActiveProfile, Config.AutoProfile, Config.NotifyDenied, Config.KeepTaskbarButton) = (n.Mode, n.ActiveProfile, n.AutoProfile, n.NotifyDenied, n.KeepTaskbarButton);
            Config.Profiles = n.Profiles; Config.Blocklists = n.Blocklists;
            Config.Rules = [.. Config.Rules.Where(r => r.BuiltIn), .. n.Rules.Where(r => !r.BuiltIn)];
        }
        Commit(); return true;
    }

    // ---- housekeeping ------------------------------------------------------------------------

    void OnSecond()
    {
        if (_stop) return;
        try
        {
            Traffic.Tick();
            int n = Interlocked.Increment(ref _ticks);
            var now = DateTime.UtcNow; bool expired;
            lock (_gate) expired = Config.Rules.RemoveAll(r => r.Expires <= now) > 0;
            if (expired) Commit();
            if (_paused != DateTime.MinValue && !Paused) Resume();
            if (n % 30 == 0) SaveHistory();
            if (n % 10 == 1) CheckNetwork();
            if (n % 300 == 0) ResolveHostRules();
            if (n % 3600 == 60) _ = UpdateLists(TimeSpan.FromHours(20));
            Second?.Invoke();
        }
        catch (Exception e) { FirewallProblem = e.Message; }
    }

    public void SaveHistory() { var u = Traffic.TakeUnsaved(); if (u.Count > 0) Store.AddUsage(Store.Hour(DateTime.UtcNow), u); }

    public async Task UpdateLists(TimeSpan olderThan)
    {
        List<Blocklist> due; lock (_gate) due = Config.Blocklists.Where(b => b.Enabled && (b.Updated == null || DateTime.UtcNow - b.Updated > olderThan)).ToList();
        if (due.Count == 0) return;
        await Task.WhenAll(due.Select(Lists.Update)).ConfigureAwait(false);
        Commit();
    }

    void CheckNetwork()
    {
        var name = _o.Network ?? CurrentNetwork();
        if (name == null || name == _network) return;
        _network = name;
        if (Config.AutoProfile && Config.Profiles.FirstOrDefault(p => p.Networks.Contains(name, StringComparer.OrdinalIgnoreCase)) is { } p && p.Name != Config.ActiveProfile)
            Update(c => c.ActiveProfile = p.Name);
        else Changed?.Invoke();
    }

    static string? CurrentNetwork()
    {
        object? mgr = null;
        try
        {
            mgr = Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("DCB00C01-570F-4A9B-8D69-199FDBA5723B"))!);
            foreach (dynamic n in ((dynamic)mgr!).GetNetworks(1)) return (string)n.GetName();
            return "";
        }
        catch (Exception e) when (e is COMException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException or InvalidCastException) { return null; }
        finally { if (mgr != null) Marshal.ReleaseComObject(mgr); }
    }

    public void Dispose()
    {
        if (_stop) return;
        _stop = true; _dirty.Set();
        using (var done = new ManualResetEvent(false)) if (_second.Dispose(done)) done.WaitOne(3000);
        _applier.Join(5000);
        _monitor?.Dispose(); _wfp?.Dispose();
        SaveHistory(); Store.Dispose();
    }
}
