using System.Net;
using Jinn.Core;

namespace Jinn.Tests;

public class UnitTests
{
    static readonly IPAddress Ip = IPAddress.Parse("93.184.215.14");
    static Rule R(RuleAction a, Scope s = Scope.AnyServer, string t = "", string app = "", int port = 0) => new() { Action = a, Scope = s, Target = t, App = app, Port = port };
    static RuleAction? Decide(params Rule[] r) => RuleSet.Decide(r, @"C:\a.exe", ["www.example.com"], Ip, 443, 6)?.Action;

    [Fact] public void SpecificServerBeatsApp() => Assert.Equal(RuleAction.Deny, Decide(R(RuleAction.Allow, app: @"c:\A.exe"), R(RuleAction.Deny, Scope.Domain, "example.com")));
    [Fact] public void AppAndHostBeatsGeneralDomain() => Assert.Equal(RuleAction.Allow, Decide(R(RuleAction.Allow, Scope.Host, "www.example.com", @"C:\a.exe"), R(RuleAction.Deny, Scope.Domain, "example.com")));
    [Fact] public void DenyWinsTies() => Assert.Equal(RuleAction.Deny, Decide(R(RuleAction.Allow), R(RuleAction.Deny)));
    [Fact] public void PortMustMatch() => Assert.Null(Decide(R(RuleAction.Deny, port: 80)));
    [Fact] public void OtherAppDoesNotMatch() => Assert.Null(Decide(R(RuleAction.Deny, app: @"C:\b.exe")));
    [Fact] public void NothingMatches() => Assert.Null(Decide());

    [Theory]
    [InlineData("www.example.com", "example.com", true)]
    [InlineData("notexample.com", "example.com", false)]
    [InlineData("example.com", "example.com", true)]
    public void Domains(string h, string d, bool ok) => Assert.Equal(ok, Names.InDomain(h, d));

    [Theory]
    [InlineData("a.b.example.com", "example.com")]
    [InlineData("news.bbc.co.uk", "bbc.co.uk")]
    [InlineData("x.d111.cloudfront.net", "d111.cloudfront.net")]
    public void Registrable(string h, string d) => Assert.Equal(d, Names.Registrable(h));

    [Theory]
    [InlineData("10.0.0.0/8", "10.255.255.255", true)]
    [InlineData("10.0.0.0/8", "11.0.0.0", false)]
    [InlineData("1.1.1.1-1.1.1.9", "1.1.1.5", true)]
    [InlineData("2001:db8::/32", "2001:db8::1", true)]
    [InlineData("0.0.0.0/0", "8.8.8.8", true)]
    [InlineData("::/0", "2001:db8::1", true)]
    [InlineData("1.1.1.1", "::ffff:1.1.1.1", true)]
    public void Ranges(string r, string ip, bool inside) { Assert.True(IpRange.TryParse(r, out var x)); Assert.Equal(inside, x.Contains(IPAddress.Parse(ip))); }

    [Theory] [InlineData("1")] [InlineData("1.2.3.4/33")] [InlineData("x")] [InlineData("2.0.0.0-1.0.0.0")]
    public void BadRanges(string s) => Assert.False(IpRange.TryParse(s, out _));

    [Fact]
    public void ListFormats()
    {
        var c = ListContent.Parse(new StringReader("# c\n0.0.0.0 ads.example.com # x\nbad.test\n||track.test^\n203.0.113.0/24 ; SBL\n10.0.0.0/8\n0.0.0.0/0\n127.0.0.1 localhost\ncom\n"));
        Assert.Equal(3, c.Domains.Count); Assert.Single(c.Ranges);
        Assert.True(c.Blocks("a.bad.test")); Assert.True(c.Blocks("ads.example.com"));
        Assert.False(c.Blocks("example.com")); Assert.False(c.Blocks("com"));
    }

    [Fact]
    public void GeoLooksUp()
    {
        var g = new Geo(File.OpenRead("geo.bin.gz"));
        Assert.Equal("US", g.Country(IPAddress.Parse("8.8.8.8")));
        Assert.Equal("US", g.Country(IPAddress.Parse("2001:4860:4860::8888")));
        Assert.Equal("LAN", g.Country(IPAddress.Parse("192.168.1.1")));
    }

    [Fact] public void DnsResultsParse() => Assert.Equal(2, Jinn.Core.Monitor.ParseResults("type:  5 cdn.x.net;::ffff:1.2.3.4;2001:db8::1;").Count);

    static string Temp() => Path.Combine(Path.GetTempPath(), "jinn-test-" + Guid.NewGuid().ToString("N"));

    [Fact]
    public void StoreRoundTrip()
    {
        var dir = Temp();
        try
        {
            using (var s = new Store(dir, false))
            {
                s.Save(new Config { Mode = Mode.Ask, Rules = [R(RuleAction.Deny, Scope.Host, "x.test"), new Rule { Session = true }, new Rule { BuiltIn = true }] });
                var c = s.Load();
                Assert.Equal(Mode.Ask, c.Mode); Assert.Single(c.Rules);
                long h = Store.Hour(DateTime.UtcNow);
                s.AddUsage(h, [new("a", "x", "US", 1, 2, 1, 0)]); s.AddUsage(h, [new("a", "x", "US", 10, 20, 1, 0), new("b", "x", "US", 5, 5, 1, 0)]);
                Assert.Equal(11, s.Totals(h).Single(u => u.App == "a").In);
                Assert.Equal((h, 16L, 27L), s.Hours(h, null).Single()); Assert.Equal(22, s.Hours(h, "a").Single().Out);
            }
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact] public void BadImportIsRefused() => Assert.Throws<FormatException>(() => Store.ImportRules("""[{"Scope":"Address","Target":"nope"}]"""));

    [Fact]
    public void SharedAddressIsNotBlockedByList()
    {
        var dir = Temp(); Directory.CreateDirectory(Path.Combine(dir, "lists"));
        try
        {
            var b = new Blocklist { Name = "t", Enabled = true };
            File.WriteAllText(Path.Combine(dir, "lists", b.Id.ToString("N") + ".txt"), "ads.test\n");
            using (var s = new Store(dir, false)) s.Save(new Config { Blocklists = [b] });
            using var e = new Engine(File.OpenRead("geo.bin.gz"), new() { Dir = dir, Protect = false, Enforce = false, Watch = false });
            e.Dns.Add("ads.test", [IPAddress.Parse("203.0.113.1"), IPAddress.Parse("203.0.113.2")]);
            e.Dns.Add("good.test", [IPAddress.Parse("203.0.113.2")]);
            var blocked = e.BuildFilters().Single(f => f.Block);
            Assert.Equal([IpRange.Of(IPAddress.Parse("203.0.113.1"))], blocked.Ranges!);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void CopiesOfOneAppShareAGroup()
    {
        static string K(string path, string name = "setup", string company = "", string? signer = null) => Apps.GroupKey(new(path, name, company, "", signer, signer != null));
        Assert.Equal(K(@"C:\a\x.exe", "Tool", "Co", "Co Ltd"), K(@"D:\b\y.exe", "Tool", "Co", "Co Ltd"));
        Assert.NotEqual(K(@"C:\a\x.exe", "Tool", "Co", "Co Ltd"), K(@"C:\b\x.exe", "Tool", "Co")); // unsigned, only claims the name
        Assert.NotEqual(K(@"C:\a\x.exe", "Tool", "Co", "Co Ltd"), K(@"C:\b\x.exe", "Tool", "Co", "Other Ltd"));
        Assert.Equal(K(@"C:\T\Temp\{23FD1157-9954-48F7-83FF-D1D82F30FF7A}\setup.exe"), K(@"C:\T\Temp\{300C0813-45DF-467C-8411-9B47C8B56C5D}\setup.exe"));
        Assert.Equal(K(@"C:\T\Temp\1d2pt5ru.32y\setup.exe"), K(@"C:\T\Temp\jinn-07bbfc9e6f494f179c56f6423ac679de\setup.exe"));
        Assert.NotEqual(K(@"C:\T\Temp\one\setup.exe"), K(@"C:\T\Temp\two\setup.exe"));
        Assert.NotEqual(K(@"C:\one\setup.exe"), K(@"C:\two\setup.exe"));
        var n = Apps.CopyNames([@"C:\T\{1}\s.exe", @"C:\T\{2}\in\s.exe"]); Assert.Equal([@"{1}\s.exe", @"{2}\…\s.exe"], n.Values);
    }

    [Fact]
    public void RulesFollowOnlyGenuineCopies()
    {
        var dir = Temp(); Directory.CreateDirectory(dir);
        try
        {
            var src = Path.Combine(Environment.SystemDirectory, "curl.exe"); var copy = Path.Combine(dir, "curl.exe"); File.Copy(src, copy);
            var i = Apps.Get(src); Assert.NotNull(i.Signer);
            Rule Gone(RuleAction a, int age, string? name) => new() { App = @"C:\gone" + age + @"\curl.exe", Action = a, Signer = i.Signer, Name = name, Created = DateTime.UtcNow.AddDays(-age) };
            Rule? Ask(params Rule[] r) => RuleSet.Decide(r, copy, [], IPAddress.Parse("203.0.113.9"), 443, 6);
            Assert.NotNull(Ask(Gone(RuleAction.Deny, 1, i.Name))); Assert.NotNull(Ask(Gone(RuleAction.Deny, 1, null)));
            Assert.Null(Ask(Gone(RuleAction.Deny, 1, "Other product")));
            Assert.Equal(RuleAction.Allow, Ask(Gone(RuleAction.Deny, 5, i.Name), Gone(RuleAction.Allow, 1, i.Name))!.Action); // newest answer
            Assert.Equal(RuleAction.Allow, Ask(Gone(RuleAction.Deny, 1, i.Name), new Rule { App = copy, Action = RuleAction.Allow, Created = DateTime.UtcNow.AddDays(-9) })!.Action); // own rule
            var rules = new List<Rule> { Gone(RuleAction.Deny, 3, null), Gone(RuleAction.Deny, 2, i.Name), Gone(RuleAction.Deny, 1, i.Name) }; RuleSet.Tidy(rules); Assert.Single(rules); Assert.Contains("gone1", rules[0].App);

            // A changed file fails its signature check, so it cannot use the real app's permission.
            var bytes = File.ReadAllBytes(copy); bytes[bytes.Length / 2] ^= 1; File.WriteAllBytes(copy, bytes); File.SetLastWriteTimeUtc(copy, DateTime.UtcNow.AddMinutes(1));
            Assert.Null(Ask(Gone(RuleAction.Allow, 1, i.Name)));
        }
        finally { Directory.Delete(dir, true); }
    }
}
