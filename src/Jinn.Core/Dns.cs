using System.Net;

namespace Jinn.Core;

/// <summary>Which names have recently resolved to which addresses, learned from the Windows DNS client.</summary>
public sealed class DnsMap
{
    readonly Lock _gate = new();
    readonly Dictionary<IPAddress, Dictionary<string, DateTime>> _byIp = [];
    static readonly TimeSpan Keep = TimeSpan.FromHours(6);
    const int MaxAddresses = 20000;

    /// <summary>Raised with the name when an address is new for it.</summary>
    public event Action<string>? Learned;

    public void Add(string host, IEnumerable<IPAddress> ips)
    {
        host = host.TrimEnd('.').ToLowerInvariant();
        if (!Names.IsHostname(host)) return;
        bool fresh = false; var now = DateTime.UtcNow;
        lock (_gate)
        {
            if (_byIp.Count > MaxAddresses) Trim(now);
            foreach (var raw in ips)
            {
                var ip = IpRange.Norm(raw);
                if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) continue;
                if (!_byIp.TryGetValue(ip, out var names)) _byIp[ip] = names = [];
                fresh |= !names.ContainsKey(host);
                names[host] = now;
            }
        }
        if (fresh) Learned?.Invoke(host);
    }

    void Trim(DateTime now)
    {
        foreach (var ip in _byIp.Where(k => k.Value.Values.Max() < now - Keep).Select(k => k.Key).ToList()) _byIp.Remove(ip);
        if (_byIp.Count > MaxAddresses)
            foreach (var ip in _byIp.OrderBy(k => k.Value.Values.Max()).Take(MaxAddresses / 4).Select(k => k.Key).ToList()) _byIp.Remove(ip);
    }

    /// <summary>Names for an address, newest first.</summary>
    public List<string> HostsOf(IPAddress ip)
    {
        lock (_gate) return _byIp.TryGetValue(IpRange.Norm(ip), out var n) ? n.OrderByDescending(x => x.Value).Select(x => x.Key).ToList() : [];
    }

    public List<(IPAddress Ip, string[] Hosts)> Snapshot() { lock (_gate) return _byIp.Select(k => (k.Key, k.Value.Keys.ToArray())).ToList(); }
}
