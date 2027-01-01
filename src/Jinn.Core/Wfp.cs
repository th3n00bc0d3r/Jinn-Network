using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;

namespace Jinn.Core;

/// <summary>One wanted filter. Address ranges in the same filter are alternatives.</summary>
public sealed class FilterSpec
{
    public string App = "";
    public IpRange[]? Ranges;
    public int Port, Protocol, Rank;
    public bool V6, Incoming, Block, Loopback;

    public string Key
    {
        get
        {
            var h = new HashCode();
            if (Ranges != null) foreach (var r in Ranges) h.Add(r);
            return $"{App.ToLowerInvariant()}|{Port}|{Protocol}|{Rank}|{V6}|{Incoming}|{Block}|{Loopback}|{Ranges?.Length}|{h.ToHashCode()}";
        }
    }
}

public sealed record Drop(string App, IPAddress Remote, int Port, int Protocol);

/// <summary>
/// Talks to the Windows Filtering Platform. The session is dynamic: if this process exits or crashes,
/// Windows removes every filter by itself, so the PC can never be left cut off.
/// </summary>
public sealed unsafe class Wfp : IDisposable
{
    static readonly Guid ConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82"), ConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4"),
        AcceptV4 = new("e1cd9fe7-f4b5-4273-96c0-592e487b8650"), AcceptV6 = new("a3b42c97-9f04-4672-b87e-cee9c483257f"),
        CondApp = new("d78e1e87-8644-4ea5-9437-d809ecefc971"), CondAddr = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045"),
        CondPort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b"), CondProto = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7"),
        CondFlags = new("632ce23b-5167-435c-86d7-e903684aa80c");

    [StructLayout(LayoutKind.Sequential)] struct Display { public char* Name, Desc; }
    [StructLayout(LayoutKind.Sequential)] struct Blob { public uint Size; public byte* Data; }
    [StructLayout(LayoutKind.Sequential)] struct Value { public uint Type; public ulong V; }
    [StructLayout(LayoutKind.Sequential)] struct Range { public Value Lo, Hi; }
    [StructLayout(LayoutKind.Sequential)] struct Condition { public Guid Field; public uint Match; public Value Value; }
    [StructLayout(LayoutKind.Sequential)] struct Session { public Guid Key; public Display D; public uint Flags, Wait, Pid; public void* Sid; public char* User; public int Kernel; }
    [StructLayout(LayoutKind.Sequential)] struct SubLayer { public Guid Key; public Display D; public uint Flags; public Guid* Provider; public Blob Data; public ushort Weight; }
    [StructLayout(LayoutKind.Sequential)] struct FwAction { public uint Type; public Guid Filter; }
    [StructLayout(LayoutKind.Sequential)]
    struct Filter
    {
        public Guid Key; public Display D; public uint Flags; public Guid* Provider; public Blob Data; public Guid Layer, SubLayer;
        public Value Weight; public uint Count; public Condition* Conditions; public FwAction Action; public ulong Ctx0, Ctx1; public Guid* Reserved; public ulong Id; public Value Effective;
    }
    [StructLayout(LayoutKind.Sequential)] struct Subscription { public void* Template; public uint Flags; public Guid Session; }

    const string Dll = "fwpuclnt.dll";
    [DllImport(Dll)] static extern uint FwpmEngineOpen0(char* server, uint auth, void* id, Session* s, out nint h);
    [DllImport(Dll)] static extern uint FwpmEngineClose0(nint h);
    [DllImport(Dll)] static extern uint FwpmSubLayerAdd0(nint h, SubLayer* s, void* sd);
    [DllImport(Dll)] static extern uint FwpmFilterAdd0(nint h, Filter* f, void* sd, out ulong id);
    [DllImport(Dll)] static extern uint FwpmFilterDeleteById0(nint h, ulong id);
    [DllImport(Dll)] static extern uint FwpmTransactionBegin0(nint h, uint flags);
    [DllImport(Dll)] static extern uint FwpmTransactionCommit0(nint h);
    [DllImport(Dll)] static extern uint FwpmTransactionAbort0(nint h);
    [DllImport(Dll, CharSet = CharSet.Unicode)] static extern uint FwpmGetAppIdFromFileName0(string file, out Blob* blob);
    [DllImport(Dll)] static extern void FwpmFreeMemory0(void** p);
    [DllImport(Dll)] static extern uint FwpmNetEventSubscribe1(nint h, Subscription* s, delegate* unmanaged[Stdcall]<nint, byte*, void> cb, nint ctx, out nint sub);
    [DllImport(Dll)] static extern uint FwpmNetEventUnsubscribe0(nint h, nint sub);

    nint _h, _sub; GCHandle _self; readonly Guid _layer = Guid.NewGuid();
    readonly Dictionary<string, ulong> _live = [];
    HashSet<ulong> _blocking = [];
    readonly Lock _gate = new();

    public event Action<Drop>? Dropped;
    public int FilterCount { get { lock (_gate) return _live.Count; } }

    static void Check(uint e, string what) { if (e != 0) throw new Win32Exception(unchecked((int)e), $"{what} failed (0x{e:X8})"); }

    public Wfp()
    {
        fixed (char* name = "Jinn Network")
        {
            var s = new Session { D = { Name = name }, Flags = 1 /* dynamic */, Wait = 10000 };
            Check(FwpmEngineOpen0(null, 10, null, &s, out _h), "Opening the Windows Filtering Platform");
            var l = new SubLayer { Key = _layer, D = { Name = name }, Weight = 0x8000 };
            Check(FwpmSubLayerAdd0(_h, &l, null), "Adding the filter layer");
        }
        _self = GCHandle.Alloc(this);
        var sub = new Subscription();
        Check(FwpmNetEventSubscribe1(_h, &sub, &OnEvent, GCHandle.ToIntPtr(_self), out _sub), "Subscribing to blocked connections");
    }

    // FWPM_NET_EVENT2 on x64. The offsets follow fwpmtypes.h; integration tests cover them.
    [UnmanagedCallersOnly(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvStdcall)])]
    static void OnEvent(nint ctx, byte* e)
    {
        try
        {
            if (*(uint*)(e + 104) != 3) return; // classify drop
            var detail = *(byte**)(e + 112);
            if (detail == null || GCHandle.FromIntPtr(ctx).Target is not Wfp me || !Volatile.Read(ref me._blocking).Contains(*(ulong*)detail)) return;
            uint flags = *(uint*)(e + 8);
            if ((flags & 0x04) == 0 || (flags & 0x20) == 0) return; // needs a remote address and an app id
            bool v6 = *(uint*)(e + 12) == 1;
            IPAddress ip = v6 ? new(new ReadOnlySpan<byte>(e + 36, 16)) : new(BitConverter.GetBytes(IPAddress.HostToNetworkOrder(*(int*)(e + 36))));
            uint size = *(uint*)(e + 64); var data = *(byte**)(e + 72);
            var app = AppPaths.FromDevice(Encoding.Unicode.GetString(data, (int)size).TrimEnd('\0'));
            var d = new Drop(app, ip, (flags & 0x10) != 0 ? *(ushort*)(e + 54) : 0, (flags & 0x01) != 0 ? *(e + 16) : 0);
            ThreadPool.QueueUserWorkItem(_ => me.Dropped?.Invoke(d));
        }
        catch { /* an exception must not cross into native code */ }
    }

    /// <summary>Moves the live filters to the wanted set in one transaction. Returns apps whose program file could not be read.</summary>
    public List<string> Apply(IEnumerable<FilterSpec> wanted)
    {
        var want = new Dictionary<string, FilterSpec>();
        foreach (var f in wanted) want.TryAdd(f.Key, f);
        var missing = new List<string>();
        lock (_gate)
        {
            if (_h == 0) return missing;
            Check(FwpmTransactionBegin0(_h, 0), "Starting a firewall update");
            var next = new Dictionary<string, ulong>();
            try
            {
                foreach (var (k, id) in _live) if (want.ContainsKey(k)) next[k] = id; else Check(FwpmFilterDeleteById0(_h, id), "Removing a filter");
                foreach (var (k, f) in want)
                    if (!next.ContainsKey(k)) { if (Add(f) is { } id) next[k] = id; else missing.Add(f.App); }
                // Publish before commit, so the first drop after the change is recognised.
                Volatile.Write(ref _blocking, [.. _blocking, .. next.Where(n => want[n.Key].Block).Select(n => n.Value)]);
                Check(FwpmTransactionCommit0(_h), "Saving a firewall update");
            }
            catch { FwpmTransactionAbort0(_h); throw; }
            _live.Clear(); foreach (var (k, v) in next) _live[k] = v;
            Volatile.Write(ref _blocking, [.. next.Where(n => want[n.Key].Block).Select(n => n.Value)]);
        }
        return missing;
    }

    ulong? Add(FilterSpec f)
    {
        Blob* app = null; byte[]? sys = null; Blob sysBlob = default;
        if (f.App == AppPaths.System) sys = Encoding.Unicode.GetBytes("System\0");
        else if (f.App != "" && FwpmGetAppIdFromFileName0(f.App, out app) != 0) return null;
        int n = f.Ranges?.Length ?? 0;
        var conds = (Condition*)NativeMemory.AllocZeroed((nuint)(n + 4), (nuint)sizeof(Condition));
        var ranges = (Range*)NativeMemory.AllocZeroed((nuint)Math.Max(n, 1), (nuint)sizeof(Range));
        var bytes = (byte*)NativeMemory.AllocZeroed((nuint)Math.Max(n, 1), 32);
        try
        {
            fixed (char* name = "Jinn Network rule") fixed (byte* sysP = sys)
            {
                uint c = 0;
                if (sys != null) { sysBlob = new Blob { Size = (uint)sys.Length, Data = sysP }; app = &sysBlob; }
                if (app != null) conds[c++] = new Condition { Field = CondApp, Value = { Type = 12, V = (ulong)app } };
                for (int i = 0; i < n; i++)
                {
                    var r = f.Ranges![i];
                    if (f.V6)
                    {
                        byte* lo = bytes + i * 32, hi = lo + 16;
                        System.Buffers.Binary.BinaryPrimitives.WriteUInt128BigEndian(new Span<byte>(lo, 16), r.From);
                        System.Buffers.Binary.BinaryPrimitives.WriteUInt128BigEndian(new Span<byte>(hi, 16), r.To);
                        ranges[i] = new Range { Lo = { Type = 11, V = (ulong)lo }, Hi = { Type = 11, V = (ulong)hi } };
                    }
                    else ranges[i] = new Range { Lo = { Type = 3, V = (ulong)r.From }, Hi = { Type = 3, V = (ulong)r.To } };
                    conds[c++] = r.IsSingle ? new Condition { Field = CondAddr, Value = ranges[i].Lo }
                                            : new Condition { Field = CondAddr, Match = 5, Value = { Type = 0x102, V = (ulong)(ranges + i) } };
                }
                if (f.Port != 0) conds[c++] = new Condition { Field = CondPort, Value = { Type = 2, V = (ulong)f.Port } };
                if (f.Protocol != 0) conds[c++] = new Condition { Field = CondProto, Value = { Type = 1, V = (ulong)f.Protocol } };
                if (f.Loopback) conds[c++] = new Condition { Field = CondFlags, Match = 6, Value = { Type = 3, V = 1 } };
                ulong weight = (ulong)f.Rank;
                var x = new Filter
                {
                    D = { Name = name }, Layer = f.Incoming ? (f.V6 ? AcceptV6 : AcceptV4) : (f.V6 ? ConnectV6 : ConnectV4), SubLayer = _layer,
                    Weight = { Type = 4, V = (ulong)&weight }, Count = c, Conditions = conds, Action = { Type = f.Block ? 0x1001u : 0x1002u },
                };
                Check(FwpmFilterAdd0(_h, &x, null, out var id), "Adding a filter");
                return id;
            }
        }
        finally
        {
            NativeMemory.Free(conds); NativeMemory.Free(ranges); NativeMemory.Free(bytes);
            if (sys == null && app != null) { void* p = app; FwpmFreeMemory0(&p); }
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_h == 0) return;
            FwpmNetEventUnsubscribe0(_h, _sub); // waits for callbacks in progress
            FwpmEngineClose0(_h); _h = 0; _live.Clear();
            _self.Free();
        }
    }
}
