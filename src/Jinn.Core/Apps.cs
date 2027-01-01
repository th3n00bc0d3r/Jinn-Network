using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Jinn.Core;

public static unsafe class AppPaths
{
    public const string System = "System";
    [DllImport("kernel32", CharSet = CharSet.Unicode)] static extern uint QueryDosDevice(string dev, StringBuilder target, int max);
    [DllImport("kernel32")] static extern nint OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32")] static extern bool CloseHandle(nint h);
    [DllImport("kernel32", CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageName(nint h, uint flags, StringBuilder s, ref int size);

    static (string Device, string Drive)[] _drives = ReadDrives();
    static (string, string)[] ReadDrives() => Enumerable.Range('A', 26).Select(c => $"{(char)c}:").Select(d =>
    {
        var sb = new StringBuilder(512);
        return (QueryDosDevice(d, sb, 512) == 0 ? "" : sb.ToString(), d);
    }).Where(x => x.Item1 != "").ToArray();

    /// <summary>\device\harddiskvolume3\x.exe becomes C:\x.exe, with the capitals used on disk.</summary>
    public static string FromDevice(string path)
    {
        if (path.Equals(System, StringComparison.OrdinalIgnoreCase)) return System;
        for (int attempt = 0; attempt < 2; attempt++)
        {
            foreach (var (dev, drive) in _drives)
                if (path.StartsWith(dev + "\\", StringComparison.OrdinalIgnoreCase)) return TrueCase(drive + path[dev.Length..]);
            _drives = ReadDrives(); // a drive may have been added
        }
        return path;
    }

    static readonly ConcurrentDictionary<string, string> Cased = new(StringComparer.OrdinalIgnoreCase);
    static string TrueCase(string p) => Cased.GetOrAdd(p, static p =>
    {
        try
        {
            var parts = p.Split('\\'); var cur = parts[0].ToUpperInvariant() + "\\";
            foreach (var s in parts.Skip(1)) cur = Directory.EnumerateFileSystemEntries(cur, s).FirstOrDefault() ?? Path.Combine(cur, s);
            return cur;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException) { return p; }
    });

    static readonly ConcurrentDictionary<int, (string Path, long At)> Pids = new();
    /// <summary>A process id is being used again, so forget the program that had it before.</summary>
    internal static void Started(int pid) { Pids.TryRemove(pid, out _); OfProcess(pid); }
    internal static void Loaded(int pid, string path) { if (pid > 4) Pids.TryAdd(pid, (FromDevice(path), Environment.TickCount64)); }

    /// <summary>Path of a running process, or null if it has gone and was never seen.</summary>
    public static string? OfProcess(int pid)
    {
        if (pid is 0 or 4) return System;
        long now = Environment.TickCount64;
        bool had = Pids.TryGetValue(pid, out var c);
        if (had && now - c.At < 15000) return c.Path;
        var h = OpenProcess(0x1000, false, pid);
        if (h != 0)
            try
            {
                var sb = new StringBuilder(1024); int n = 1024;
                if (QueryFullProcessImageName(h, 0, sb, ref n)) { Pids[pid] = (sb.ToString(), now); return sb.ToString(); }
            }
            finally { CloseHandle(h); }
        return had ? c.Path : null;
    }
}

public sealed record AppInfo(string Path, string Name, string Company, string Version, string? Signer, bool Trusted);

/// <summary>Display name and verified publisher of a program file, cached until the file changes.</summary>
public static unsafe partial class Apps
{
    static readonly ConcurrentDictionary<string, (long Stamp, AppInfo Info)> Cache = new(StringComparer.OrdinalIgnoreCase);

    public static AppInfo Get(string path)
    {
        if (path == AppPaths.System) return new(path, "Windows Kernel", "Microsoft", "", null, true);
        var f = new FileInfo(path);
        if (!f.Exists) return new(path, NameFrom(path), "", "", null, false);
        long stamp = f.LastWriteTimeUtc.Ticks ^ f.Length;
        if (Cache.TryGetValue(path, out var c) && c.Stamp == stamp) return c.Info;
        string name = NameFrom(path), company = "", version = "";
        try
        {
            var v = FileVersionInfo.GetVersionInfo(path);
            if (!string.IsNullOrWhiteSpace(v.FileDescription)) name = v.FileDescription.Trim();
            company = v.CompanyName?.Trim() ?? ""; version = v.ProductVersion?.Trim() ?? "";
        }
        catch (Exception e) when (e is IOException or ArgumentException) { }
        if (Path.GetFileName(path).Equals("svchost.exe", StringComparison.OrdinalIgnoreCase)) name = "Windows Services";
        bool ok = Verify(path); string? signer = null;
        if (ok)
            try
            {
#pragma warning disable SYSLIB0057 // no replacement reads the signer of an executable
                using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
                signer = cert.GetNameInfo(X509NameType.SimpleName, false);
            }
            catch (System.Security.Cryptography.CryptographicException) { }
        var info = new AppInfo(path, name, company, version, signer, ok);
        Cache[path] = (stamp, info);
        return info;
    }

    /// <summary>
    /// The same for every copy of one app, wherever its program file is. Installers, for example, run from a new temporary folder each time.
    /// An unsigned file can claim any name, so it never shares a key with a signed one.
    /// </summary>
    public static string GroupKey(AppInfo i) => (i.Signer != null ? $"signed|{i.Name}|{i.Signer}"
        : i.Company != "" && i.Path != AppPaths.System ? $"unsigned|{i.Name}|{i.Company}|{Path.GetFileName(i.Path)}"
        : "file|" + RandomFolder().Replace(i.Path, @"\Temp\*\")).ToLowerInvariant();
    /// <summary>A temporary folder named by chance: a GUID, or a name like 1d2pt5ru.32y.</summary>
    [System.Text.RegularExpressions.GeneratedRegex(@"\\Temp\\(?:[^\\]*(?:[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})[^\\]*|[0-9a-z]{8}\.[0-9a-z]{3})\\", System.Text.RegularExpressions.RegexOptions.IgnoreCase)]
    private static partial System.Text.RegularExpressions.Regex RandomFolder();

    /// <summary>Short names for copies of one app: the first folder in which they differ, and the file.</summary>
    public static Dictionary<string, string> CopyNames(IReadOnlyList<string> paths)
    {
        var parts = paths.Select(p => p.Split('\\')).ToList(); int shortest = parts.Min(p => p.Length), same = 0;
        while (same < shortest - 1 && parts.All(p => p[same].Equals(parts[0][same], StringComparison.OrdinalIgnoreCase))) same++;
        var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < paths.Count; i++)
        {
            var p = parts[i]; int left = p.Length - 1 - same;
            names[paths[i]] = left <= 0 ? p[^1] : p[same] + (left > 1 ? @"\…\" : @"\") + p[^1];
        }
        return names;
    }

    /// <summary>What was last known about a program file, also after it has been deleted.</summary>
    public static AppInfo? Known(string path) => File.Exists(path) ? Get(path) : Cache.TryGetValue(path, out var c) ? c.Info : null;

    static string NameFrom(string p) => p == "" ? "Any app" : Path.GetFileNameWithoutExtension(p) is { Length: > 0 } n ? n : p;

    [StructLayout(LayoutKind.Sequential)] struct TrustFile { public uint Size; public char* Path; public nint File; public Guid* Subject; }
    [StructLayout(LayoutKind.Sequential)]
    struct TrustData
    {
        public uint Size; public void* Policy, Sip; public uint Ui, Revocation, Union; public TrustFile* File;
        public uint State; public nint StateData; public char* Url; public uint Flags, UiContext; public void* Sig;
    }
    [DllImport("wintrust")] static extern int WinVerifyTrust(nint wnd, Guid* action, TrustData* data);

    /// <summary>True when the file carries a valid embedded signature. Checked offline.</summary>
    static bool Verify(string path)
    {
        var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
        fixed (char* p = path)
        {
            var f = new TrustFile { Size = (uint)sizeof(TrustFile), Path = p };
            var d = new TrustData { Size = (uint)sizeof(TrustData), Ui = 2, Union = 1, File = &f, State = 1, Flags = 0x1000 };
            int r = WinVerifyTrust(-1, &action, &d);
            d.State = 2; WinVerifyTrust(-1, &action, &d);
            return r == 0;
        }
    }
}
