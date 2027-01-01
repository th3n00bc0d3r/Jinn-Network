using System.Buffers.Binary;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Jinn.Core;

/// <summary>Offline address-to-country lookup (DB-IP Lite, CC BY 4.0). Nothing is sent over the network.</summary>
public sealed class Geo
{
    readonly uint[] _s4; readonly string[] _c4; readonly ulong[] _s6; readonly string[] _c6;
    public Geo(Stream gz)
    {
        using var z = new GZipStream(gz, CompressionMode.Decompress);
        var ms = new MemoryStream(); z.CopyTo(ms);
        var b = ms.GetBuffer().AsSpan(0, (int)ms.Length);
        var names = new Dictionary<string, string>();
        string Cc(ReadOnlySpan<byte> x) { var s = Encoding.ASCII.GetString(x); return names.TryGetValue(s, out var n) ? n : names[s] = s; }
        int n4 = BinaryPrimitives.ReadInt32LittleEndian(b), p = 4;
        _s4 = new uint[n4]; _c4 = new string[n4];
        for (int i = 0; i < n4; i++, p += 6) { _s4[i] = BinaryPrimitives.ReadUInt32LittleEndian(b[p..]); _c4[i] = Cc(b.Slice(p + 4, 2)); }
        int n6 = BinaryPrimitives.ReadInt32LittleEndian(b[p..]); p += 4;
        _s6 = new ulong[n6]; _c6 = new string[n6];
        for (int i = 0; i < n6; i++, p += 10) { _s6[i] = BinaryPrimitives.ReadUInt64LittleEndian(b[p..]); _c6[i] = Cc(b.Slice(p + 8, 2)); }
    }

    /// <summary>ISO country code, "LAN" for local addresses, or "" when unknown.</summary>
    public string Country(IPAddress ip)
    {
        ip = IpRange.Norm(ip);
        foreach (var r in IpRange.Reserved) if (r.Contains(ip)) return "LAN";
        var b = ip.GetAddressBytes(); string cc;
        if (ip.AddressFamily == AddressFamily.InterNetwork) cc = At(_s4, _c4, BinaryPrimitives.ReadUInt32BigEndian(b));
        else cc = At(_s6, _c6, BinaryPrimitives.ReadUInt64BigEndian(b));
        return cc == "ZZ" ? "" : cc;
    }
    static string At<T>(T[] starts, string[] cc, T v) where T : IComparable<T>
    {
        int i = Array.BinarySearch(starts, v);
        if (i < 0) i = ~i - 1;
        return i < 0 ? "" : cc[i];
    }
}
