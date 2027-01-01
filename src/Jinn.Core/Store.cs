using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace Jinn.Core;

/// <summary>Settings and history on disk. The folder is writable by administrators only, so another program cannot edit the rules.</summary>
public sealed class Store : IDisposable
{
    static readonly JsonSerializerOptions Json = new() { WriteIndented = true };
    public string Dir { get; }
    readonly SqliteConnection _db;
    readonly Lock _gate = new();
    public static string DefaultDir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "JinnNetwork");

    public Store(string dir, bool protect)
    {
        Dir = dir;
        Directory.CreateDirectory(dir);
        if (protect) Protect(dir);
        Directory.CreateDirectory(ListDir);
        _db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = Path.Combine(dir, "history.db"), Pooling = false }.ToString());
        _db.Open();
        Exec("PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS usage(hour INTEGER, app TEXT, host TEXT, country TEXT, bin INTEGER, bout INTEGER, conns INTEGER, denied INTEGER, PRIMARY KEY(hour,app,host)) WITHOUT ROWID;");
        Exec($"DELETE FROM usage WHERE hour < {Hour(DateTime.UtcNow.AddMonths(-12))}");
    }

    public string ListDir => Path.Combine(Dir, "lists");

    static void Protect(string dir)
    {
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var s = new DirectorySecurity();
        s.SetAccessRuleProtection(true, false);
        s.SetOwner(admins);
        foreach (var sid in new[] { admins, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null) })
            s.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(dir).SetAccessControl(s);
    }

    string ConfigPath => Path.Combine(Dir, "config.json");

    public Config Load()
    {
        if (!File.Exists(ConfigPath)) return new Config();
        try { return JsonSerializer.Deserialize<Config>(File.ReadAllText(ConfigPath)) ?? new Config(); }
        catch (JsonException)
        {
            // Keep the unreadable file so rules can be recovered by hand.
            File.Copy(ConfigPath, ConfigPath + ".broken", true);
            return new Config();
        }
    }

    public void Save(Config c)
    {
        var all = c.Rules;
        string text;
        try { c.Rules = all.Where(r => !r.Session && !r.BuiltIn).ToList(); text = JsonSerializer.Serialize(c, Json); }
        finally { c.Rules = all; }
        lock (_gate)
        {
            File.WriteAllText(ConfigPath + ".tmp", text);
            File.Move(ConfigPath + ".tmp", ConfigPath, true);
        }
    }

    public static string ExportRules(IEnumerable<Rule> rules) => JsonSerializer.Serialize(rules.Where(r => !r.BuiltIn && !r.Temporary), Json);
    public static List<Rule> ImportRules(string text)
    {
        var rules = JsonSerializer.Deserialize<List<Rule>>(text) ?? [];
        foreach (var r in rules)
        {
            if (r.Problem() is { } p) throw new FormatException($"Rule for {(r.App == "" ? "any app" : r.App)}: {p}");
            r.Id = Guid.NewGuid(); r.BuiltIn = false;
        }
        return rules;
    }

    public static long Hour(DateTime utc) => new DateTimeOffset(utc).ToUnixTimeSeconds() / 3600;

    void Exec(string sql) { lock (_gate) { using var c = _db.CreateCommand(); c.CommandText = sql; c.ExecuteNonQuery(); } }

    public void AddUsage(long hour, IEnumerable<Usage> rows)
    {
        lock (_gate)
        {
            using var t = _db.BeginTransaction();
            using var c = _db.CreateCommand();
            c.Transaction = t;
            c.CommandText = "INSERT INTO usage VALUES($h,$a,$o,$c,$i,$u,$n,$d) ON CONFLICT DO UPDATE SET bin=bin+$i,bout=bout+$u,conns=conns+$n,denied=denied+$d";
            foreach (var r in rows)
            {
                c.Parameters.Clear();
                c.Parameters.AddWithValue("$h", hour); c.Parameters.AddWithValue("$a", r.App); c.Parameters.AddWithValue("$o", r.Host);
                c.Parameters.AddWithValue("$c", r.Country); c.Parameters.AddWithValue("$i", r.In); c.Parameters.AddWithValue("$u", r.Out);
                c.Parameters.AddWithValue("$n", r.Conns); c.Parameters.AddWithValue("$d", r.Denied);
                c.ExecuteNonQuery();
            }
            t.Commit();
        }
    }

    public List<Usage> Totals(long fromHour) => Query("SELECT app,host,MAX(country),SUM(bin),SUM(bout),SUM(conns),SUM(denied) FROM usage WHERE hour>=$f GROUP BY app,host", fromHour,
        r => new Usage(r.GetString(0), r.GetString(1), r.GetString(2), r.GetInt64(3), r.GetInt64(4), r.GetInt64(5), r.GetInt64(6)));

    public List<(long Hour, long In, long Out)> Hours(long fromHour, string? app) =>
        Query("SELECT hour,SUM(bin),SUM(bout) FROM usage WHERE hour>=$f AND ($a='' OR app=$a) GROUP BY hour ORDER BY hour", fromHour, r => (r.GetInt64(0), r.GetInt64(1), r.GetInt64(2)), app);

    List<T> Query<T>(string sql, long from, Func<SqliteDataReader, T> map, string? app = null)
    {
        lock (_gate)
        {
            using var c = _db.CreateCommand();
            c.CommandText = sql; c.Parameters.AddWithValue("$f", from);
            if (sql.Contains("$a")) c.Parameters.AddWithValue("$a", app ?? "");
            using var r = c.ExecuteReader();
            var list = new List<T>();
            while (r.Read()) list.Add(map(r));
            return list;
        }
    }

    public void ClearHistory() => Exec("DELETE FROM usage");
    public void Dispose() => _db.Dispose();
}

public sealed record Usage(string App, string Host, string Country, long In, long Out, long Conns, long Denied);
