using System.Diagnostics;
using System.Net;
using Jinn.Core;

namespace Jinn.Tests;

/// <summary>
/// Real filters on the real PC. Every rule names a private copy of curl.exe, and the ask-by-default filter is
/// limited to that copy too, so nothing else on the computer is affected. Needs administrator rights and internet.
/// </summary>
public abstract class LiveBase : IDisposable
{
    protected readonly string _dir = Path.Combine(Path.GetTempPath(), "jinn-live-" + Guid.NewGuid().ToString("N"));
    protected readonly string _curl; protected readonly Engine _e;

    protected LiveBase()
    {
        Directory.CreateDirectory(_dir);
        _curl = Path.Combine(_dir, $"jinn-curl-{Guid.NewGuid().ToString("N")[..8]}.exe"); // own name, as rules follow an app to other folders
        // If a firewall on this PC blocks new programs, name a curl it already allows here, and run one Live class at a time.
        if (Environment.GetEnvironmentVariable("JINN_TEST_CURL") is { Length: > 0 } allowed) _curl = allowed;
        else File.Copy(Path.Combine(Environment.SystemDirectory, "curl.exe"), _curl);
        _e = new Engine(File.OpenRead("geo.bin.gz"), new() { Dir = Path.Combine(_dir, "data"), Protect = false, LimitDefaultTo = _curl, Suffix = "-Test-" + GetType().Name });
        Thread.Sleep(1500);
        Assert.Null(_e.Problem);
    }
    public void Dispose() { _e.Dispose(); Directory.Delete(_dir, true); }

    protected int Curl(string url, string extra = "")
    {
        using var p = Process.Start(new ProcessStartInfo(_curl, $"-s -o NUL -m 6 {extra} {url}") { CreateNoWindow = true })!;
        p.WaitForExit(); return p.ExitCode;
    }
    protected bool Until(Func<bool> f, int ms = 5000) { var t = Stopwatch.StartNew(); while (t.ElapsedMilliseconds < ms) { if (f()) return true; Thread.Sleep(50); } return f(); }
}

public sealed class LiveRuleTests : LiveBase
{
    [Fact]
    public void TrafficIsSeenWithNameAndCountry()
    {
        Assert.Equal(0, Curl("https://example.com/"));
        Flow? f = null;
        Assert.True(Until(() => (f = _e.Traffic.Snapshot().FirstOrDefault(x => x.App.Equals(_curl, StringComparison.OrdinalIgnoreCase) && x.Host == "example.com")) is { In: > 500, Out: > 100 }),
            string.Join("\n", _e.Traffic.Snapshot().Where(x => x.App.Contains("curl") || x.App.StartsWith("Unknown") || x.Host.Contains("example")).Select(x => $"{x.App} {x.Host} {x.In}/{x.Out}")));
        Assert.Equal(443, f!.Port); Assert.NotEqual("", f.Country);
    }

    [Fact]
    public void DenyAppBlocksAndRemovingRestores()
    {
        Assert.Equal(0, Curl("https://example.com/"));
        var r = new Rule { App = _curl, Action = RuleAction.Deny };
        _e.Put(r); Thread.Sleep(400);
        Assert.NotEqual(0, Curl("https://example.com/"));
        Assert.True(Until(() => _e.Traffic.Snapshot().Any(x => x.Denied > 0 && x.App.Equals(_curl, StringComparison.OrdinalIgnoreCase))));
        _e.Remove([r.Id]); Thread.Sleep(400);
        Assert.Equal(0, Curl("https://example.com/"));
    }

    [Fact]
    public void DenyFollowsASignedAppToANewFolder()
    {
        Assert.Equal(0, Curl("https://example.com/")); // otherwise something else is blocking, and this would prove nothing
        _e.Put(new Rule { App = _curl, Action = RuleAction.Deny }); Thread.Sleep(400);
        for (int i = 0; i < 2; i++)
        {
            // Like an installer: a new folder each run, and the one the rule was made for is gone.
            var dir = Path.Combine(_dir, "run" + i); Directory.CreateDirectory(dir); var copy = Path.Combine(dir, Path.GetFileName(_curl));
            if (i == 0) File.Move(_curl, copy); else File.Copy(Path.Combine(_dir, "run0", Path.GetFileName(_curl)), copy);
            using var p = Process.Start(new ProcessStartInfo(copy, "-s -o NUL -m 15 --limit-rate 50k https://speed.cloudflare.com/__down?bytes=20000000") { CreateNoWindow = true })!;
            Thread.Sleep(2500); long a = Total(copy); Thread.Sleep(2000); long b = Total(copy); if (!p.HasExited) p.Kill(); p.WaitForExit();
            Assert.True(b - a < 5000, $"still moving: {b - a} bytes"); Assert.Equal(RuleAction.Deny, _e.WholeApp(copy)?.Action);
            using var again = Process.Start(new ProcessStartInfo(copy, "-s -o NUL -m 6 https://example.com/") { CreateNoWindow = true })!; again.WaitForExit(); Assert.NotEqual(0, again.ExitCode);
        }
        long Total(string app) => _e.Traffic.Snapshot().Where(x => x.App.Equals(app, StringComparison.OrdinalIgnoreCase)).Sum(x => x.In);
    }

    [Fact]
    public void HostRuleBlocksOnlyThatHost()
    {
        _e.Put(new Rule { App = _curl, Action = RuleAction.Deny, Scope = Scope.Host, Target = "example.com" }); Thread.Sleep(1200);
        Assert.NotEqual(0, Curl("https://example.com/"));
        Assert.Equal(0, Curl("https://www.wikipedia.org/"));
    }

}

public sealed class LiveAskTests : LiveBase
{
    [Fact]
    public void AskStopsThenAllowLetsThrough()
    {
        Ask? ask = null; _e.AskUser += a => ask ??= a;
        _e.SetMode(Mode.Ask, false); Thread.Sleep(400);
        Assert.NotEqual(0, Curl("https://example.com/"));
        Assert.True(Until(() => ask != null));
        Assert.Equal(_curl, ask!.App, true); Assert.Equal("example.com", ask.Host); Assert.Equal(443, ask.Port); Assert.Equal(6, ask.Protocol);
        _e.Put(new Rule { App = _curl, Action = RuleAction.Allow, Scope = Scope.Host, Target = ask.Host }); Thread.Sleep(1200);
        Assert.Equal(0, Curl("https://example.com/"));
        Assert.NotEqual(0, Curl("https://www.wikipedia.org/"));
    }

    [Fact]
    public void AllowingTheAppOpensEveryServerAndPassiveNeedsNoAnswer()
    {
        _e.SetMode(Mode.Ask, false); Thread.Sleep(400);
        Assert.NotEqual(0, Curl("https://example.com/"));
        _e.SetMode(Mode.Allow, false); Thread.Sleep(400);
        Assert.Equal(0, Curl("https://example.com/"));
        _e.SetMode(Mode.Ask, false); Thread.Sleep(400);
        Assert.NotEqual(0, Curl("https://example.com/"));
        _e.Put(new Rule { App = _curl, Action = RuleAction.Allow }); Thread.Sleep(400);
        Assert.Equal(0, Curl("https://example.com/")); Assert.Equal(0, Curl("https://www.wikipedia.org/"));
    }

    [Fact]
    public void DenyCutsARunningDownload()
    {
        using var p = Process.Start(new ProcessStartInfo(_curl, "-s -o NUL -m 20 --limit-rate 50k https://speed.cloudflare.com/__down?bytes=20000000") { CreateNoWindow = true })!;
        Assert.True(Until(() => _e.Traffic.Snapshot().Any(x => x.App.Equals(_curl, StringComparison.OrdinalIgnoreCase) && x.In > 50000), 8000));
        _e.Put(new Rule { App = _curl, Action = RuleAction.Deny }); Thread.Sleep(1500);
        long a = Total(); Thread.Sleep(2500); long b = Total();
        if (!p.HasExited) p.Kill();
        Assert.True(b - a < 20000, $"still moving: {b - a} bytes");
        long Total() => _e.Traffic.Snapshot().Where(x => x.App.Equals(_curl, StringComparison.OrdinalIgnoreCase)).Sum(x => x.In);
    }

    [Fact]
    public void ClosingRemovesEveryFilter()
    {
        _e.Put(new Rule { App = _curl, Action = RuleAction.Deny }); Thread.Sleep(400);
        Assert.NotEqual(0, Curl("https://example.com/"));
        _e.Dispose();
        Assert.Equal(0, Curl("https://example.com/"));
    }
}

public sealed class LiveListTests : LiveBase
{
    [Fact]
    public void ListedRangeIsBlockedWithoutAsking()
    {
        // 203.0.113.0/24 is reserved for documentation, so no real traffic is touched.
        var b = new Blocklist { Name = "t", Enabled = true }; bool asked = false; _e.AskUser += _ => asked = true;
        File.WriteAllText(Path.Combine(_e.Store.ListDir, b.Id.ToString("N") + ".txt"), "203.0.113.0/24\n");
        _e.Lists.Load([b]); _e.Update(c => c.Blocklists.Add(b)); _e.SetMode(Mode.Ask, false); Thread.Sleep(400);
        Assert.NotEqual(0, Curl("http://203.0.113.7/"));
        Assert.True(Until(() => _e.Traffic.Snapshot().Any(x => x.Host == "203.0.113.7" && x.Denied > 0)));
        Thread.Sleep(900); Assert.False(asked);
    }

    [Fact]
    public async Task SuggestedListsDownload()
    {
        var lists = ListManager.Presets(); await Task.WhenAll(lists.Select(_e.Lists.Update));
        Assert.All(lists, b => { Assert.Null(b.Error); Assert.True(b.Entries > 50, b.Name); });
    }
}
