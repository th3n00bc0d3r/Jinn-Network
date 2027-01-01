using System.IO.Pipes;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using Jinn.Core;

namespace Jinn.Tests;

/// <summary>The link between the window and the service. Needs administrator rights, like the link itself.</summary>
public sealed class PipeTests : IDisposable
{
    readonly string _dir = Path.Combine(Path.GetTempPath(), "jinn-pipe-" + Guid.NewGuid().ToString("N")), _name = "jinn-test-" + Guid.NewGuid().ToString("N");
    readonly Engine _e; readonly PipeServer _s; readonly EngineClient _c;
    public PipeTests() { _e = new Engine(Engine.GeoData(), new() { Dir = _dir, Protect = false, Enforce = false, Watch = false }); _s = new(_e, _name); _c = new(_name); }
    public void Dispose() { _c.Dispose(); _s.Dispose(); _e.Dispose(); Directory.Delete(_dir, true); }

    [Fact]
    public void RulesAndSettingsReachTheEngine()
    {
        var r = new Rule { Action = RuleAction.Deny, Scope = Scope.Domain, Target = "x.test" };
        _c.Put(r); Assert.Contains(_e.Rules(), x => x.Id == r.Id); Assert.Contains(_c.Rules(), x => x.Id == r.Id);
        int builtIn = _e.Rules().Count(x => x.BuiltIn); Assert.True(builtIn > 0);
        _c.Update(c => { c.Rules.Clear(); c.Profiles.Add(new() { Name = "Home" }); });
        Assert.Equal(builtIn, _e.Rules().Count); Assert.Equal("Home", _e.Config.Profiles.Single().Name); // built-in rules cannot be removed
        _c.SetMode(Mode.Ask, false); Assert.Equal(Mode.Ask, _e.Config.Mode); Assert.Equal(Mode.Ask, _c.Config.Mode);
        _c.Pause(TimeSpan.FromMinutes(5)); Assert.True(_e.Paused && _c.Paused); _c.Resume(); Assert.False(_e.Paused || _c.Paused);
    }

    [Fact]
    public void ANewerChangeIsNotOverwritten()
    {
        bool once = false;
        _c.Update(c => { if (!once) { once = true; _e.Put(new Rule { Action = RuleAction.Deny, Scope = Scope.Host, Target = "a.test" }); } c.NotifyDenied = true; });
        Assert.True(_e.Config.NotifyDenied); Assert.Contains(_e.Rules(), r => r.Target == "a.test");
    }

    [Fact]
    public void TrafficAndHistoryArrive()
    {
        _e.Traffic.Add(@"C:\a.exe", IPAddress.Parse("8.8.8.8"), 443, 6, 1000, 50); _e.Traffic.Tick();
        _c.WantTraffic = true; var t = DateTime.UtcNow; while (_c.Flows().Count == 0 && DateTime.UtcNow - t < TimeSpan.FromSeconds(5)) Thread.Sleep(20);
        var f = _c.Flows().Single(); Assert.Equal((1000, 50, 443, "US", IPAddress.Parse("8.8.8.8")), (f.In, f.Out, f.Port, f.Country, f.Ip)); Assert.Equal((1000L, 50L), _c.Recent()[^1]);
        long h = Store.Hour(DateTime.UtcNow) - 1; Assert.Equal(1000, _c.Totals(h).Single().In); Assert.Equal(50, _c.Hours(h, null).Single().Out);
    }

    [Fact]
    public async Task QuestionsArrive()
    {
        _e.PutBack(new(new(@"C:\a.exe", "x.test", true, IPAddress.Parse("1.2.3.4"), 443, 6, "US"), null, null, DateTime.UtcNow));
        var n = await _c.NextNotice(default); Assert.Equal("x.test", n!.Ask!.Host); Assert.Equal(IPAddress.Parse("1.2.3.4"), n.Ask.Ip);
    }

    [Fact] public void BadRulesAreRefused() => Assert.Throws<EngineException>(() => _c.Put(new Rule { Scope = Scope.Address, Target = "nope" }));

    [Fact]
    public void OnlyAdministratorsMayConnect()
    {
        using var p = new NamedPipeClientStream(".", _name, PipeDirection.InOut); p.Connect(3000);
        var allowed = p.GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<PipeAccessRule>().Where(r => r.AccessControlType == AccessControlType.Allow).Select(r => (SecurityIdentifier)r.IdentityReference).ToList();
        Assert.Equal(2, allowed.Count); Assert.All(allowed, s => Assert.True(s.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) || s.IsWellKnown(WellKnownSidType.LocalSystemSid)));
    }

    [Fact]
    public void AnImpostorIsNotTrusted()
    {
        var name = "jinn-fake-" + Guid.NewGuid().ToString("N"); var s = new PipeSecurity(); var me = WindowsIdentity.GetCurrent().User!;
        s.SetOwner(me); s.AddAccessRule(new(me, PipeAccessRights.FullControl, AccessControlType.Allow));
        using var fake = NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, s); _ = fake.WaitForConnectionAsync();
        Assert.Contains("pretending", Assert.Throws<EngineException>(() => new EngineClient(name)).Message);
    }
}
