using System.Net;

namespace Jinn.Core;

public sealed class ListContent
{
    public readonly HashSet<string> Domains = new(StringComparer.OrdinalIgnoreCase);
    public readonly List<IpRange> Ranges = [];
    public int Count => Domains.Count + Ranges.Count;

    public bool Blocks(string host)
    {
        for (int i = 0; ;)
        {
            if (Domains.Contains(i == 0 ? host : host[i..])) return true;
            int dot = host.IndexOf('.', i);
            if (dot < 0 || host.IndexOf('.', dot + 1) < 0) return false; // never match a bare top-level domain
            i = dot + 1;
        }
    }

    /// <summary>Reads hosts files, plain domain lists, IP / CIDR / range lists and simple ||domain^ lines.</summary>
    public static ListContent Parse(TextReader reader)
    {
        var c = new ListContent();
        while (reader.ReadLine() is { } line)
        {
            int cut = line.IndexOfAny(['#', ';', '!']);
            if (cut >= 0) line = line[..cut];
            line = line.Trim();
            if (line.Length == 0) continue;
            if (line.StartsWith("||") && line.EndsWith('^')) line = line[2..^1];
            var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2 && IPAddress.TryParse(parts[0], out _)) { foreach (var h in parts.Skip(1)) AddDomain(h); continue; }
            if (parts.Length != 1) continue;
            if (IpRange.TryParse(parts[0], out var r))
            {
                // A list must never be able to cut off the local network or most of the internet.
                bool tooWide = r.To - r.From >= (UInt128.One << (r.V6 ? 104 : 24));
                if (!tooWide && !IpRange.Reserved.Any(x => x.Overlaps(r))) c.Ranges.Add(r);
            }
            else AddDomain(parts[0]);
        }
        return c;
        void AddDomain(string d)
        {
            d = d.TrimStart('*').Trim('.');
            if (d.Contains('.') && Names.IsHostname(d)) c.Domains.Add(d.ToLowerInvariant());
        }
    }
}

public sealed class ListManager(Store store)
{
    static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(60), MaxResponseContentBufferSize = 64 << 20 };
    readonly Dictionary<Guid, ListContent> _loaded = [];
    readonly Lock _gate = new();

    public static List<Blocklist> Presets() =>
    [
        new() { Name = "StevenBlack Unified", Url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", About = "Advertising, tracking and malware hosts" },
        new() { Name = "URLhaus Malware", Url = "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt", About = "Hosts currently spreading malware" },
        new() { Name = "Spamhaus DROP", Url = "https://www.spamhaus.org/drop/drop.txt", About = "Address ranges run by criminal networks" },
    ];

    string FileOf(Blocklist b) => Path.Combine(store.Dir, "lists", b.Id.ToString("N") + ".txt");

    public void Load(IEnumerable<Blocklist> lists)
    {
        foreach (var b in lists.Where(b => b.Enabled && File.Exists(FileOf(b))))
            using (var r = File.OpenText(FileOf(b))) Set(b, ListContent.Parse(r));
    }

    void Set(Blocklist b, ListContent c) { lock (_gate) _loaded[b.Id] = c; b.Entries = c.Count; }

    public async Task Update(Blocklist b)
    {
        try
        {
            if (!Uri.TryCreate(b.Url, UriKind.Absolute, out var u) || u.Scheme != "https") throw new InvalidOperationException("The address must start with https://");
            var text = await Http.GetStringAsync(u).ConfigureAwait(false);
            var c = ListContent.Parse(new StringReader(text));
            if (c.Count == 0) throw new InvalidOperationException("No usable entries were found at that address.");
            await File.WriteAllTextAsync(FileOf(b), text).ConfigureAwait(false);
            Set(b, c); b.Updated = DateTime.UtcNow; b.Error = null;
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or InvalidOperationException or IOException) { b.Error = e.Message; }
    }

    public void Remove(Blocklist b) { lock (_gate) _loaded.Remove(b.Id); if (File.Exists(FileOf(b))) File.Delete(FileOf(b)); }

    public List<ListContent> Active(IEnumerable<Blocklist> lists) { lock (_gate) return lists.Where(b => b.Enabled && _loaded.ContainsKey(b.Id)).Select(b => _loaded[b.Id]).ToList(); }
}
