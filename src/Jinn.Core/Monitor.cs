using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace Jinn.Core;

/// <summary>Everything one app has exchanged with one server.</summary>
public sealed class Flow
{
    public required string App, Host, Country;
    public IPAddress Ip = IPAddress.None;
    public int Port, Protocol;
    public long In, Out, Conns, Denied;
    public double RateIn, RateOut;
    public DateTime Last, LastDenied;
    internal long TickIn, TickOut, SavedIn, SavedOut, SavedConns, SavedDenied;
    public Flow Copy() => (Flow)MemberwiseClone();
}

/// <summary>Live traffic per app and server.</summary>
public sealed class Traffic(DnsMap dns, Geo geo)
{
    readonly Dictionary<(string, string), Flow> _flows = [];
    readonly Lock _gate = new();
    public const int Seconds = 300;
    readonly (long In, long Out)[] _ring = new (long, long)[Seconds]; int _pos;

    Flow Get(string app, IPAddress ip)
    {
        var host = dns.HostsOf(ip).FirstOrDefault() ?? ip.ToString();
        var key = (app.ToLowerInvariant(), host);
        if (!_flows.TryGetValue(key, out var f))
        {
            // The name often arrives just after the first packets: carry the address-only entry over.
            var bare = (key.Item1, ip.ToString());
            if (host != bare.Item2 && _flows.Remove(bare, out var old)) f = Rename(old, host);
            else f = new Flow { App = app, Host = host, Country = geo.Country(ip) };
            _flows[key] = f;
        }
        f.Ip = ip;
        return f;
    }
    static Flow Rename(Flow o, string host) => new()
    {
        App = o.App, Host = host, Country = o.Country, Ip = o.Ip, Port = o.Port, Protocol = o.Protocol, In = o.In, Out = o.Out, Conns = o.Conns, Denied = o.Denied, Last = o.Last, LastDenied = o.LastDenied,
        TickIn = o.TickIn, TickOut = o.TickOut, SavedIn = o.SavedIn, SavedOut = o.SavedOut, SavedConns = o.SavedConns, SavedDenied = o.SavedDenied,
    };

    public void Add(string app, IPAddress ip, int port, int proto, long received, long sent, bool connect = false)
    {
        ip = IpRange.Norm(ip);
        lock (_gate)
        {
            var f = Get(app, ip);
            f.Port = port; f.Protocol = proto; f.Last = DateTime.UtcNow;
            f.In += received; f.Out += sent; f.TickIn += received; f.TickOut += sent;
            if (connect || f.Conns == 0) f.Conns++;
            _ring[_pos].In += received; _ring[_pos].Out += sent;
        }
    }

    public void Deny(string app, IPAddress ip, int port, int proto)
    {
        lock (_gate) { var f = Get(app, IpRange.Norm(ip)); f.Port = port; f.Protocol = proto; f.Denied++; f.Last = f.LastDenied = DateTime.UtcNow; }
    }

    /// <summary>Call once a second.</summary>
    public void Tick()
    {
        lock (_gate)
        {
            foreach (var f in _flows.Values)
            {
                f.RateIn = f.RateIn * .4 + f.TickIn * .6; f.RateOut = f.RateOut * .4 + f.TickOut * .6;
                if (f.RateIn < 1) f.RateIn = 0;
                if (f.RateOut < 1) f.RateOut = 0;
                f.TickIn = f.TickOut = 0;
            }
            _pos = (_pos + 1) % Seconds; _ring[_pos] = default;
        }
    }

    public List<Flow> Snapshot() { lock (_gate) return _flows.Values.Select(f => f.Copy()).ToList(); }

    /// <summary>Finished seconds, oldest first.</summary>
    public (long In, long Out)[] Recent() { lock (_gate) return Enumerable.Range(1, Seconds - 1).Select(i => _ring[(_pos + i) % Seconds]).ToArray(); }

    /// <summary>What has changed since the last call, for the history database.</summary>
    public List<Usage> TakeUnsaved()
    {
        lock (_gate)
        {
            var list = new List<Usage>();
            foreach (var f in _flows.Values)
            {
                if (f.In == f.SavedIn && f.Out == f.SavedOut && f.Conns == f.SavedConns && f.Denied == f.SavedDenied) continue;
                list.Add(new(f.App, f.Host, f.Country, f.In - f.SavedIn, f.Out - f.SavedOut, f.Conns - f.SavedConns, f.Denied - f.SavedDenied));
                (f.SavedIn, f.SavedOut, f.SavedConns, f.SavedDenied) = (f.In, f.Out, f.Conns, f.Denied);
            }
            // Old idle entries are already in the database.
            var old = DateTime.UtcNow.AddHours(-24);
            foreach (var k in _flows.Where(x => x.Value.Last < old).Select(x => x.Key).ToList()) _flows.Remove(k);
            return list;
        }
    }
}

/// <summary>Reads network and DNS activity from Windows event tracing.</summary>
public sealed class Monitor : IDisposable
{
    readonly Traffic _traffic; readonly DnsMap _dns;
    TraceEventSession? _net, _names; Timer? _flush;
    volatile HashSet<IPAddress> _local = [];
    public string? Problem { get; private set; }
    /// <summary>A program has just started. Raised on the tracing thread, so handlers must be quick.</summary>
    public event Action<string>? Started;

    public Monitor(Traffic traffic, DnsMap dns) { _traffic = traffic; _dns = dns; }

    public void Start(string suffix = "")
    {
        ReadLocal();
        NetworkChange.NetworkAddressChanged += OnAddress;
        try
        {
            _net = new TraceEventSession("JinnNetwork-Traffic" + suffix) { StopOnDispose = true };
            _net.EnableKernelProvider(KernelTraceEventParser.Keywords.NetworkTCPIP | KernelTraceEventParser.Keywords.Process | KernelTraceEventParser.Keywords.ImageLoad);
            var k = _net.Source.Kernel;
            // A short-lived program may be gone before its traffic is reported. Its path arrives with the image load event.
            k.ProcessStart += e => { AppPaths.Started(e.ProcessID); if (AppPaths.OfProcess(e.ProcessID) is { } p) Started?.Invoke(p); };
            k.ImageLoad += e => { if (e.FileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) { AppPaths.Loaded(e.ProcessID, e.FileName); Started?.Invoke(AppPaths.FromDevice(e.FileName)); } };
            k.TcpIpConnect += e => On(e.ProcessID, e.saddr, e.sport, e.daddr, e.dport, 6, 0, 0, true);
            k.TcpIpConnectIPV6 += e => On(e.ProcessID, e.saddr, e.sport, e.daddr, e.dport, 6, 0, 0, true);
            k.TcpIpSend += e => On(e.ProcessID, e.saddr, e.sport, e.daddr, e.dport, 6, 0, e.size);
            k.TcpIpSendIPV6 += e => On(e.ProcessID, e.saddr, e.sport, e.daddr, e.dport, 6, 0, e.size);
            k.TcpIpRecv += e => On(e.ProcessID, e.saddr, e.sport, e.daddr, e.dport, 6, e.size, 0);
            k.TcpIpRecvIPV6 += e => On(e.ProcessID, e.saddr, e.sport, e.daddr, e.dport, 6, e.size, 0);
            k.UdpIpSend += e => On(e.ProcessID, e.saddr, e.sport, e.daddr, e.dport, 17, 0, e.size);
            k.UdpIpSendIPV6 += e => On(e.ProcessID, e.saddr, e.sport, e.daddr, e.dport, 17, 0, e.size);
            k.UdpIpRecv += e => On(e.ProcessID, e.saddr, e.sport, e.daddr, e.dport, 17, e.size, 0);
            k.UdpIpRecvIPV6 += e => On(e.ProcessID, e.saddr, e.sport, e.daddr, e.dport, 17, e.size, 0);
            Run(_net, "traffic");

            _names = new TraceEventSession("JinnNetwork-Names" + suffix) { StopOnDispose = true };
            _names.EnableProvider(new Guid("1C95126E-7EEA-49A9-A3FE-A378B03DDB4D"), TraceEventLevel.Informational);
            _names.Source.Dynamic.All += e =>
            {
                if ((int)e.ID != 3008 || e.PayloadByName("QueryName") is not string q) return;
                _dns.Add(q, ParseResults(e.PayloadByName("QueryResults") as string));
            };
            Run(_names, "names");
            // Windows hands events over about once a second by default; rules need names sooner than that.
            _flush = new Timer(_ => { try { _net?.Flush(); _names?.Flush(); } catch { /* session closing */ } }, null, 100, 100);
        }
        catch (Exception e) { Problem = "Live monitoring could not start: " + e.Message; }
        ThreadPool.QueueUserWorkItem(_ => Seed());
    }

    public static List<IPAddress> ParseResults(string? results)
    {
        var list = new List<IPAddress>();
        foreach (var s in (results ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            if ((s.Contains('.') || s.Contains(':')) && IPAddress.TryParse(s, out var ip)) list.Add(IpRange.Norm(ip));
        return list;
    }

    void Run(TraceEventSession s, string name) => new Thread(() =>
    {
        try { s.Source.Process(); } catch (Exception e) { Problem = "Live monitoring stopped: " + e.Message; }
    }) { IsBackground = true, Name = "jinn-" + name }.Start();

    void On(int pid, IPAddress a, int ap, IPAddress b, int bp, int proto, long received, long sent, bool connect = false)
    {
        // Which side is remote differs between event kinds, so compare with this PC's own addresses.
        a = IpRange.Norm(a); b = IpRange.Norm(b);
        var local = _local;
        bool aLocal = IPAddress.IsLoopback(a) || local.Contains(a), bLocal = IPAddress.IsLoopback(b) || local.Contains(b);
        if (aLocal && bLocal) return;
        if (bLocal) (b, bp) = (a, ap);
        _traffic.Add(AppPaths.OfProcess(pid) ?? "Unknown process", b, bp, proto, received, sent, connect);
    }

    void OnAddress(object? s, EventArgs e) => ReadLocal();
    void ReadLocal()
    {
        try { _local = NetworkInterface.GetAllNetworkInterfaces().SelectMany(n => n.GetIPProperties().UnicastAddresses).Select(u => IpRange.Norm(u.Address)).ToHashSet(); }
        catch (NetworkInformationException) { }
    }

    /// <summary>Names Windows had already looked up before we started.</summary>
    void Seed()
    {
        try
        {
            using var q = new ManagementObjectSearcher(@"root\StandardCimv2", "SELECT Entry,Data,Type FROM MSFT_DNSClientCache");
            foreach (var o in q.Get())
                using (o) if (o["Entry"] is string h && Convert.ToInt32(o["Type"]) is 1 or 28 && o["Data"] is string d && IPAddress.TryParse(d, out var ip) && o["Entry"] is string h2) _dns.Add(h2, [ip]);
        }
        catch (Exception e) when (e is ManagementException or System.Runtime.InteropServices.COMException or UnauthorizedAccessException) { }
    }

    public void Dispose()
    {
        NetworkChange.NetworkAddressChanged -= OnAddress;
        _flush?.Dispose(); _net?.Dispose(); _names?.Dispose();
    }
}
