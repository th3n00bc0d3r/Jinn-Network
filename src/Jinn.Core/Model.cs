using System.Net;
using System.Net.Sockets;
using System.Text.Json.Serialization;

namespace Jinn.Core;

[JsonConverter(typeof(JsonStringEnumConverter))] public enum RuleAction { Allow, Deny }
[JsonConverter(typeof(JsonStringEnumConverter))] public enum Scope { AnyServer, LocalNetwork, Address, Domain, Host }
[JsonConverter(typeof(JsonStringEnumConverter))] public enum Direction { Outgoing, Incoming, Both }
[JsonConverter(typeof(JsonStringEnumConverter))] public enum Mode { Allow, Ask, Deny }

/// <summary>One firewall rule. An empty <see cref="App"/> means any app.</summary>
public sealed class Rule
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string App { get; set; } = "";
    public RuleAction Action { get; set; }
    public Scope Scope { get; set; }
    /// <summary>Host, domain, or IP / CIDR, depending on <see cref="Scope"/>.</summary>
    public string Target { get; set; } = "";
    public int Port { get; set; }
    /// <summary>0 any, 6 TCP, 17 UDP.</summary>
    public int Protocol { get; set; }
    public Direction Direction { get; set; }
    public string? Profile { get; set; }
    public DateTime? Expires { get; set; }
    public bool Session { get; set; }
    public bool Enabled { get; set; } = true;
    public bool BuiltIn { get; set; }
    public string Note { get; set; } = "";
    /// <summary>Publisher seen when the rule was made. An allow rule stops applying if it changes.</summary>
    public string? Signer { get; set; }
    /// <summary>Name of the app when the rule was made. With <see cref="Signer"/> it recognises the app in another folder.</summary>
    public string? Name { get; set; }
    public DateTime Created { get; set; } = DateTime.UtcNow;

    [JsonIgnore] public bool Temporary => Session || Expires != null;

    /// <summary>
    /// The one definition of precedence: a more specific server wins, then a named app, then a port,
    /// then a protocol; on a tie deny wins. It is used as the WFP filter weight as well as by <see cref="RuleSet"/>.
    /// </summary>
    [JsonIgnore]
    public int Rank => RankOf(SpecificityOf(), App != "", Port != 0, Protocol != 0, Action == RuleAction.Deny);

    public static int RankOf(int target, bool app, bool port, bool proto, bool deny) =>
        1 + target * 16 + (app ? 8 : 0) + (port ? 4 : 0) + (proto ? 2 : 0) + (deny ? 1 : 0);

    int SpecificityOf() => Scope switch
    {
        Scope.AnyServer => 0,
        Scope.LocalNetwork => 1,
        Scope.Address => IpRange.TryParse(Target, out var r) && r.IsSingle ? 4 : 2,
        Scope.Domain => 3,
        _ => 4,
    };

    public bool ActiveAt(DateTime utcNow, string profile) =>
        Enabled && (Expires == null || Expires > utcNow) && (string.IsNullOrEmpty(Profile) || Profile == profile);

    public bool Matches(string app, IReadOnlyCollection<string> hosts, IPAddress ip, int port, int proto, bool incoming = false)
    {
        if (App != "" && !App.Equals(app, StringComparison.OrdinalIgnoreCase) && !Follows(app)) return false;
        if (Port != 0 && Port != port || Protocol != 0 && Protocol != proto) return false;
        if (Direction != Direction.Both && Direction == Direction.Incoming != incoming) return false;
        return Scope switch
        {
            Scope.AnyServer => true,
            Scope.LocalNetwork => IpRange.Local.Any(r => r.Contains(ip)),
            Scope.Address => IpRange.TryParse(Target, out var r) && r.Contains(ip),
            _ => hosts.Any(MatchesHost),
        };
    }

    /// <summary>
    /// True for another copy of this rule's app: the same file name and product name, signed by the same verified publisher.
    /// Installers and self-updating apps run from a new folder each time, so a rule for one path alone would not hold them.
    /// </summary>
    public bool Follows(string app) =>
        Signer != null && App != "" && !BuiltIn && Path.GetFileName(App.AsSpan()).Equals(Path.GetFileName(app.AsSpan()), StringComparison.OrdinalIgnoreCase)
        && !App.Equals(app, StringComparison.OrdinalIgnoreCase) && Apps.Get(app) is var i && i.Signer == Signer && (Name == null || Name == i.Name);

    /// <summary>Rules with the same key answer the same question, so only one of them can count for an app.</summary>
    internal (Scope, string, int, int, Direction) Question => (Scope, Target, Port, Protocol, Direction);

    public bool MatchesHost(string host) => Scope switch
    {
        Scope.Host => host.Equals(Target, StringComparison.OrdinalIgnoreCase),
        Scope.Domain => Names.InDomain(host, Target),
        _ => false,
    };

    /// <summary>Returns a problem in plain words, or null when the rule is usable.</summary>
    public string? Problem()
    {
        if (Port is < 0 or > 65535) return "Port must be between 0 and 65535.";
        if (Scope == Scope.Address && !IpRange.TryParse(Target, out _)) return "Enter an IP address, or a range such as 10.0.0.0/8.";
        if (Scope is Scope.Host or Scope.Domain && !Names.IsHostname(Target)) return "Enter a name such as example.com.";
        if (Scope is Scope.Host or Scope.Domain && Direction != Direction.Outgoing) return "Name rules only work for outgoing connections.";
        return null;
    }

    public Rule Clone() => (Rule)MemberwiseClone();
}

public static class RuleSet
{
    public static List<Rule> Active(Config c) { var now = DateTime.UtcNow; return c.Rules.Where(r => r.ActiveAt(now, c.ActiveProfile) && Engine.SignerOk(r)).ToList(); }

    /// <summary>The rule covering a whole app, used for the switch beside its name.</summary>
    public static Rule? WholeApp(Config c, string app)
    {
        var now = DateTime.UtcNow;
        return For(c.Rules.Where(r => r.ActiveAt(now, c.ActiveProfile) && Engine.SignerOk(r)), app).LastOrDefault(r => r is { Scope: Scope.AnyServer, Port: 0, Protocol: 0 } && r.Direction != Direction.Incoming && r.App != "");
    }

    /// <summary>The rules that count for one app. Its own rule beats one made for another copy; between copies, the newest answer counts.</summary>
    public static List<Rule> For(IEnumerable<Rule> active, string app)
    {
        var all = active as ICollection<Rule> ?? active.ToList();
        var own = all.Where(r => r.App == "" || r.App.Equals(app, StringComparison.OrdinalIgnoreCase)).ToList();
        own.InsertRange(0, Followed(all, app)); return own;
    }
    public static IEnumerable<Rule> Followed(IEnumerable<Rule> active, string app)
    {
        var all = active as ICollection<Rule> ?? active.ToList(); var other = all.Where(r => r.Follows(app)).ToList();
        if (other.Count == 0) return other;
        var own = all.Where(r => r.App.Equals(app, StringComparison.OrdinalIgnoreCase)).Select(r => r.Question).ToHashSet();
        return other.Where(r => !own.Contains(r.Question)).GroupBy(r => r.Question).Select(g => g.MaxBy(r => r.Created)!);
    }

    /// <summary>Drops lasting rules for program files that are gone when a newer rule answers the same question for the same app.</summary>
    public static void Tidy(List<Rule> rules)
    {
        static bool Lasting(Rule r) => r is { BuiltIn: false, Enabled: true, Temporary: false, Signer: not null };
        var old = rules.Where(r => Lasting(r) && !File.Exists(r.App)).Where(r => rules.Any(n => n != r && Lasting(n) && n.Created > r.Created && n.Signer == r.Signer && n.Profile == r.Profile && n.Question == r.Question
            && (n.Name == null || r.Name == null || n.Name == r.Name) && Path.GetFileName(n.App).Equals(Path.GetFileName(r.App), StringComparison.OrdinalIgnoreCase))).ToHashSet();
        rules.RemoveAll(old.Contains);
    }

    public static Rule? Decide(IEnumerable<Rule> active, string app, IReadOnlyCollection<string> hosts, IPAddress ip, int port, int proto, bool incoming = false)
    {
        Rule? best = null;
        foreach (var r in For(active, app))
            if ((best == null || r.Rank > best.Rank) && r.Matches(app, hosts, ip, port, proto, incoming)) best = r;
        return best;
    }
}

public static class Names
{
    public static bool InDomain(string host, string domain) =>
        host.Equals(domain, StringComparison.OrdinalIgnoreCase) ||
        host.Length > domain.Length && host[host.Length - domain.Length - 1] == '.' && host.EndsWith(domain, StringComparison.OrdinalIgnoreCase);

    public static bool IsHostname(string s) =>
        s.Length is > 0 and < 254 && !IPAddress.TryParse(s, out _) &&
        s.Split('.').All(l => l.Length is > 0 and < 64 && l.All(c => char.IsLetterOrDigit(c) || c is '-' or '_'));

    // Common two-part public suffixes, so "bbc.co.uk" is not shortened to "co.uk".
    static readonly HashSet<string> SecondLevel = ["co", "com", "net", "org", "gov", "ac", "edu", "gob", "ne", "or", "go"];
    static readonly string[] Shared = ["cloudfront.net", "amazonaws.com", "azurewebsites.net", "github.io", "herokuapp.com", "pages.dev", "workers.dev", "blogspot.com", "appspot.com", "web.app"];

    /// <summary>The domain a person would recognise: cdn.a.example.com becomes example.com.</summary>
    public static string Registrable(string host)
    {
        var p = host.Split('.');
        if (p.Length <= 2) return host;
        int keep = p[^1].Length == 2 && SecondLevel.Contains(p[^2]) ? 3 : 2;
        foreach (var s in Shared) if (InDomain(host, s)) keep = s.Split('.').Length + 1;
        return string.Join('.', p[^Math.Min(keep, p.Length)..]);
    }
}

/// <summary>An inclusive address range of one family.</summary>
public readonly record struct IpRange(UInt128 From, UInt128 To, bool V6)
{
    public bool IsSingle => From == To;
    public static UInt128 Num(IPAddress a)
    {
        UInt128 n = 0;
        foreach (var b in a.GetAddressBytes()) n = n << 8 | b;
        return n;
    }
    public static IpRange Of(IPAddress a) { a = Norm(a); var n = Num(a); return new(n, n, a.AddressFamily == AddressFamily.InterNetworkV6); }
    public static IPAddress Norm(IPAddress a)
    {
        if (a.IsIPv4MappedToIPv6) return a.MapToIPv4();
        return a.AddressFamily == AddressFamily.InterNetworkV6 && a.ScopeId != 0 ? new IPAddress(a.GetAddressBytes()) : a;
    }
    public bool Contains(IPAddress a) { a = Norm(a); var n = Num(a); return a.AddressFamily == AddressFamily.InterNetworkV6 == V6 && n >= From && n <= To; }
    public bool Overlaps(IpRange o) => V6 == o.V6 && From <= o.To && o.From <= To;

    public static bool TryParse(string s, out IpRange r)
    {
        r = default; s = s.Trim();
        int dash = s.IndexOf('-'), slash = s.IndexOf('/');
        if (dash > 0)
        {
            if (!Addr(s[..dash], out var a) || !Addr(s[(dash + 1)..], out var b) || a.AddressFamily != b.AddressFamily || Num(a) > Num(b)) return false;
            r = new(Num(a), Num(b), a.AddressFamily == AddressFamily.InterNetworkV6); return true;
        }
        if (!Addr(slash > 0 ? s[..slash] : s, out var ip)) return false;
        bool v6 = ip.AddressFamily == AddressFamily.InterNetworkV6; int bits = v6 ? 128 : 32, len = bits;
        if (slash > 0 && (!int.TryParse(s[(slash + 1)..], out len) || len < 0 || len > bits)) return false;
        UInt128 host = len == bits ? 0 : (len == 0 && v6 ? UInt128.MaxValue : (UInt128.One << (bits - len)) - 1), n = Num(ip) & ~host;
        r = new(n, n | host, v6); return true;
    }
    // IPAddress.Parse accepts "1" as 0.0.0.1, so IPv4 must have four parts.
    static bool Addr(string s, out IPAddress a)
    {
        s = s.Trim(); a = IPAddress.None;
        if (!s.Contains(':') && s.Split('.').Length != 4 || !IPAddress.TryParse(s, out var x)) return false;
        a = Norm(x); return true;
    }
    static IpRange P(string s) => TryParse(s, out var r) ? r : throw new FormatException(s);
    public static readonly IpRange[] Local = [P("10.0.0.0/8"), P("172.16.0.0/12"), P("192.168.0.0/16"), P("169.254.0.0/16"), P("224.0.0.0/4"), P("255.255.255.255"), P("fe80::/10"), P("fc00::/7"), P("ff00::/8")];
    public static readonly IpRange[] Reserved = [.. Local, P("0.0.0.0/8"), P("127.0.0.0/8"), P("::/127")];
}

public sealed class Blocklist
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public string Url { get; set; } = "";
    public string About { get; set; } = "";
    public bool Enabled { get; set; }
    public DateTime? Updated { get; set; }
    public int Entries { get; set; }
    public string? Error { get; set; }
}

public sealed class Profile
{
    public string Name { get; set; } = "";
    /// <summary>Network names that switch this profile on.</summary>
    public List<string> Networks { get; set; } = [];
}

public sealed class Config
{
    public Mode Mode { get; set; } = Mode.Allow;
    public string ActiveProfile { get; set; } = "";
    public bool AutoProfile { get; set; } = true;
    public bool NotifyDenied { get; set; }
    /// <summary>Closing the window minimises it instead of leaving only the icon beside the clock.</summary>
    public bool KeepTaskbarButton { get; set; }
    public List<Rule> Rules { get; set; } = [];
    public List<Profile> Profiles { get; set; } = [];
    public List<Blocklist> Blocklists { get; set; } = [];
}
