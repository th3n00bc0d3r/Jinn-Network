using System.Buffers.Binary;
using System.IO.Pipes;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Jinn.Core;

/// <summary>Something the person at the PC should hear about: a question, or an app that was denied.</summary>
public sealed record Notice(Ask? Ask, string? DeniedApp, string? DeniedHost, DateTime At);

/// <summary>What the interface needs. Served by <see cref="Engine"/> itself, or by the service through <see cref="EngineClient"/>.</summary>
public interface IEngine : IDisposable
{
    Config Config { get; }
    string? Problem { get; }
    string NetworkName { get; }
    int FilterCount { get; }
    DateTime PausedUntil { get; }
    bool Paused { get; }
    bool IsService { get; }
    /// <summary>False while no window shows traffic, so the service need not send it.</summary>
    bool WantTraffic { set; }
    event Action? Changed;
    event Action? Second;
    List<Rule> Rules();
    void Put(Rule r);
    void Remove(IEnumerable<Guid> ids);
    /// <summary>The change may run more than once and on a fresh copy, so it must look items up in the argument.</summary>
    void Update(Action<Config> change);
    void Pause(TimeSpan t);
    void Resume();
    void SetMode(Mode m, bool allowSeen);
    List<Flow> Flows();
    (long In, long Out)[] Recent();
    List<Usage> Totals(long fromHour);
    List<(long Hour, long In, long Out)> Hours(long fromHour, string? app);
    void ClearHistory();
    Task UpdateList(Guid id);
    void RemoveList(Guid id);
    Task<Notice?> NextNotice(CancellationToken ct);
    Rule? Decide(string app, IReadOnlyCollection<string> hosts, IPAddress ip, int port, int proto);
    Rule? WholeApp(string app);
}

public sealed class EngineException(string message, Exception? inner = null) : Exception(message, inner);

static class Wire
{
    public const int MaxFrame = 64 << 20;
    public static readonly JsonSerializerOptions Json = new() { IncludeFields = true, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull, Converters = { new Ip() } };
    sealed class Ip : JsonConverter<IPAddress>
    {
        public override IPAddress Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => IPAddress.Parse(r.GetString()!);
        public override void Write(Utf8JsonWriter w, IPAddress v, JsonSerializerOptions o) => w.WriteStringValue(v.ToString());
    }

    public sealed class Request
    {
        public string Do = ""; public Rule? Rule; public Guid[]? Ids; public Config? Config; public long Number; public double Seconds; public Mode Mode; public bool Flag; public string? App;
    }
    public sealed class Reply
    {
        public string? Error; public bool Stale; public State? State; public List<Usage>? Totals; public List<(long, long, long)>? Hours; public Notice? Notice;
    }
    public sealed class State
    {
        public long Rev; public Config? Config; public string? Problem; public string Network = ""; public int Filters; public DateTime PausedUntil; public List<Flow>? Flows; public (long, long)[]? Recent;
    }

    public static async Task Send<T>(Stream s, T value, CancellationToken ct)
    {
        var body = JsonSerializer.SerializeToUtf8Bytes(value, Json); var all = new byte[body.Length + 4];
        BinaryPrimitives.WriteInt32LittleEndian(all, body.Length); body.CopyTo(all, 4);
        await s.WriteAsync(all, ct).ConfigureAwait(false);
    }
    public static async Task<T> Receive<T>(Stream s, CancellationToken ct)
    {
        var head = new byte[4]; await s.ReadExactlyAsync(head, ct).ConfigureAwait(false);
        int n = BinaryPrimitives.ReadInt32LittleEndian(head);
        if (n is < 0 or > MaxFrame) throw new InvalidDataException("Message too large.");
        var body = new byte[n]; await s.ReadExactlyAsync(body, ct).ConfigureAwait(false);
        return JsonSerializer.Deserialize<T>(body, Json) ?? throw new InvalidDataException("Empty message.");
    }
}

/// <summary>Lets administrators on this PC, and nobody else, control an engine. One request per connection.</summary>
public sealed class PipeServer : IDisposable
{
    public const string DefaultName = "JinnNetwork-Control";
    readonly Engine _e; readonly string _name; readonly CancellationTokenSource _stop = new(); readonly Task _loop;

    public PipeServer(Engine e, string name = DefaultName)
    {
        _e = e; _name = name;
        var first = Make(true); // fails if another program already took the name
        _loop = Task.Run(() => Loop(first));
    }

    NamedPipeServerStream Make(bool first)
    {
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var s = new PipeSecurity();
        s.SetOwner(admins);
        s.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        s.AddAccessRule(new(admins, PipeAccessRights.FullControl, AccessControlType.Allow));
        s.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(_name, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | (first ? PipeOptions.FirstPipeInstance : 0), 0, 0, s);
    }

    async Task Loop(NamedPipeServerStream p)
    {
        while (!_stop.IsCancellationRequested)
        {
            bool ok = true;
            try { await p.WaitForConnectionAsync(_stop.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            catch (IOException) { ok = false; } // the caller left at once
            var next = Make(false); // before the old one closes, so the name is never free
            if (ok) _ = Handle(p); else p.Dispose();
            p = next;
        }
        p.Dispose();
    }

    async Task Handle(NamedPipeServerStream p)
    {
        using (p)
            try
            {
                using var t = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token); t.CancelAfter(TimeSpan.FromSeconds(10));
                var q = await Wire.Receive<Wire.Request>(p, t.Token).ConfigureAwait(false);
                Wire.Reply r;
                try { r = await Answer(q).ConfigureAwait(false); }
                catch (Exception e) when (e is not OperationCanceledException) { r = new() { Error = e.Message }; }
                try
                {
                    using var w = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token); w.CancelAfter(TimeSpan.FromSeconds(10));
                    await Wire.Send(p, r, w.Token).ConfigureAwait(false);
                    await p.ReadAsync(new byte[1], w.Token).ConfigureAwait(false); // returns when the caller has read it all and closed
                }
                catch (IOException) when (r.Notice != null) { _e.PutBack(r.Notice); }
            }
            catch (Exception e) when (e is IOException or OperationCanceledException or JsonException or InvalidDataException or ObjectDisposedException) { }
    }

    async Task<Wire.Reply> Answer(Wire.Request q)
    {
        switch (q.Do)
        {
            case "state": return new() { State = _e.ReadState(q.Number, q.Flag) };
            case "put": _e.Put(q.Rule!); break;
            case "remove": _e.Remove(q.Ids!); break;
            case "config": return new() { Stale = !_e.Replace(q.Number, q.Config!) };
            case "pause": _e.Pause(TimeSpan.FromSeconds(Math.Clamp(q.Seconds, 1, 3600))); break;
            case "resume": _e.Resume(); break;
            case "mode": _e.SetMode(q.Mode, q.Flag); break;
            case "totals": return new() { Totals = _e.Totals(q.Number) };
            case "hours": return new() { Hours = _e.Hours(q.Number, q.App) };
            case "clear": _e.ClearHistory(); break;
            case "updateList": await _e.UpdateList(q.Ids![0]).ConfigureAwait(false); break;
            case "removeList": _e.RemoveList(q.Ids![0]); break;
            case "notice":
                using (var t = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token)) { t.CancelAfter(TimeSpan.FromSeconds(20)); return new() { Notice = await _e.NextNotice(t.Token).ConfigureAwait(false) }; }
            default: throw new ArgumentException("Unknown request.");
        }
        return new();
    }

    public void Dispose() { _stop.Cancel(); try { _loop.Wait(3000); } catch (AggregateException) { } }
}

/// <summary>The interface's view of an engine running in the service.</summary>
public sealed class EngineClient : IEngine
{
    readonly string _name; readonly CancellationTokenSource _stop = new(); readonly AutoResetEvent _wake = new(false); readonly Thread _poll;
    readonly SemaphoreSlim _reading = new(1);
    volatile Wire.State _s = new() { Rev = -1, Config = new() }; volatile string? _lost; volatile bool _want;
    List<Flow> _flows = []; (long, long)[] _recent = new (long, long)[Traffic.Seconds - 1];
    public event Action? Changed;
    public event Action? Second;

    public EngineClient(string name = PipeServer.DefaultName)
    {
        _name = name; Refresh().GetAwaiter().GetResult();
        _poll = new Thread(Poll) { IsBackground = true, Name = "jinn-poll" }; _poll.Start();
    }

    public Config Config => _s.Config!;
    public string? Problem => _lost ?? _s.Problem;
    public string NetworkName => _s.Network;
    public int FilterCount => _s.Filters;
    public DateTime PausedUntil => _s.PausedUntil;
    public bool Paused => PausedUntil > DateTime.UtcNow;
    public bool IsService => true;
    public bool WantTraffic { set { bool on = value && !_want; _want = value; if (on) _wake.Set(); } }

    async Task<Wire.Reply> Call(Wire.Request q, int seconds = 15)
    {
        try
        {
            using var t = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token); t.CancelAfter(TimeSpan.FromSeconds(seconds));
            using var p = new NamedPipeClientStream(".", _name, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Anonymous);
            await p.ConnectAsync(5000, t.Token).ConfigureAwait(false);
            // Any program may create a pipe with this name while the service is down. Only trust one owned by administrators or Windows.
            if (p.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier o || !o.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) && !o.IsWellKnown(WellKnownSidType.LocalSystemSid))
                throw new EngineException("Another program is pretending to be the Jinn Network service.");
            await Wire.Send(p, q, t.Token).ConfigureAwait(false);
            var r = await Wire.Receive<Wire.Reply>(p, t.Token).ConfigureAwait(false);
            return r.Error == null ? r : throw new EngineException(r.Error);
        }
        catch (Exception e) when (e is IOException or TimeoutException or OperationCanceledException or UnauthorizedAccessException or JsonException or InvalidDataException)
        { throw new EngineException("The Jinn Network service is not answering.", e); }
    }
    // Run off the caller's context, so the interface thread can wait without a deadlock.
    Wire.Reply Do(Wire.Request q) => Task.Run(() => Call(q)).GetAwaiter().GetResult();

    async Task<bool> Refresh()
    {
        await _reading.WaitAsync().ConfigureAwait(false);
        try
        {
            var old = _s; var n = (await Call(new() { Do = "state", Number = old.Rev, Flag = _want }).ConfigureAwait(false)).State!;
            n.Config ??= old.Config;
            if (n.Flows != null) Volatile.Write(ref _flows, n.Flows);
            if (n.Recent != null) Volatile.Write(ref _recent, n.Recent);
            _s = n;
            return n.Rev != old.Rev || n.PausedUntil != old.PausedUntil || n.Problem != old.Problem || n.Network != old.Network;
        }
        finally { _reading.Release(); }
    }

    void Poll()
    {
        while (!_stop.IsCancellationRequested)
        {
            WaitHandle.WaitAny([_wake, _stop.Token.WaitHandle], 1000);
            if (_stop.IsCancellationRequested) return;
            bool changed;
            try { changed = Refresh().GetAwaiter().GetResult() | _lost != null; _lost = null; }
            catch (EngineException e) { changed = _lost == null; _lost = e.Message + " Trying again…"; }
            if (changed) Changed?.Invoke();
            Second?.Invoke();
        }
    }

    void DoAndRefresh(Wire.Request q) { Do(q); Task.Run(Refresh).GetAwaiter().GetResult(); Changed?.Invoke(); }

    public List<Rule> Rules() => [.. Config.Rules];
    public void Put(Rule r) => DoAndRefresh(new() { Do = "put", Rule = r });
    public void Remove(IEnumerable<Guid> ids) => DoAndRefresh(new() { Do = "remove", Ids = ids.ToArray() });
    public void Update(Action<Config> change)
    {
        for (int i = 0; i < 5; i++)
        {
            var s = _s; var copy = JsonSerializer.Deserialize<Config>(JsonSerializer.Serialize(s.Config, Wire.Json), Wire.Json)!;
            change(copy);
            bool stale = Do(new() { Do = "config", Number = s.Rev, Config = copy }).Stale;
            Task.Run(Refresh).GetAwaiter().GetResult();
            if (!stale) { Changed?.Invoke(); return; }
        }
        throw new EngineException("The settings kept changing. Please try again.");
    }
    public void Pause(TimeSpan t) => DoAndRefresh(new() { Do = "pause", Seconds = t.TotalSeconds });
    public void Resume() => DoAndRefresh(new() { Do = "resume" });
    public void SetMode(Mode m, bool allowSeen) => DoAndRefresh(new() { Do = "mode", Mode = m, Flag = allowSeen });
    public List<Flow> Flows() => Volatile.Read(ref _flows);
    public (long In, long Out)[] Recent() => Volatile.Read(ref _recent);
    public List<Usage> Totals(long fromHour) => Do(new() { Do = "totals", Number = fromHour }).Totals ?? [];
    public List<(long Hour, long In, long Out)> Hours(long fromHour, string? app) => Do(new() { Do = "hours", Number = fromHour, App = app }).Hours ?? [];
    public void ClearHistory() => Do(new() { Do = "clear" });
    public async Task UpdateList(Guid id) { await Call(new() { Do = "updateList", Ids = [id] }, 90).ConfigureAwait(false); _wake.Set(); }
    public void RemoveList(Guid id) => DoAndRefresh(new() { Do = "removeList", Ids = [id] });
    public async Task<Notice?> NextNotice(CancellationToken ct)
    {
        try { return (await Call(new() { Do = "notice" }, 30).ConfigureAwait(false)).Notice; }
        catch (EngineException) { await Task.Delay(2000, ct).ConfigureAwait(false); return null; }
    }
    public Rule? Decide(string app, IReadOnlyCollection<string> hosts, IPAddress ip, int port, int proto) => RuleSet.Decide(RuleSet.Active(Config), app, hosts, ip, port, proto);
    public Rule? WholeApp(string app) => RuleSet.WholeApp(Config, app);
    public void Dispose() { if (_stop.IsCancellationRequested) return; _stop.Cancel(); _poll.Join(3000); }
}
