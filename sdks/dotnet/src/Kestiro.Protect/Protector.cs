// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Kestiro.Protect;

/// <summary>Checks requests and calls, and keeps the connection to Kestiro.</summary>
internal sealed class Protector
{
    public const string Version = "0.1.0";

    /// <summary>Checks rule updates. Only Kestiro can sign them.</summary>
    private const string ReleaseKey = "gazl74dkDGJOyKHAA7qAl87BcCk/51W+M9h5x+ow3F4=";

    private static readonly string[] Hidden = ["pass", "secret", "token", "key", "auth", "card", "cvv", "ssn", "pin"];

    private sealed record State(Rules Rules, Config Config, Calls Calls);

    private readonly string url, tokenId = "", tokenSecret = "";
    private readonly bool connected, loud;
    private readonly byte[] settingsKey = [];
    private readonly byte[][] ruleKeys;
    private readonly string? cache;
    private readonly HttpClient? web;
    private readonly ConcurrentQueue<Dictionary<string, object?>> events = new();
    private readonly SemaphoreSlim arrived = new(0);
    private readonly Dictionary<string, JsonElement> kept = [];
    private long requests, callCount, blocked, micros, dropped, lastOk = Stopwatch.GetTimestamp();
    private volatile State state;
    private volatile bool closed;

    public static string Setting(string name) => (Environment.GetEnvironmentVariable(name) ?? "").Trim();

    public static string BuiltInRules()
    {
        using var r = new StreamReader(typeof(Protector).Assembly.GetManifestResourceStream("rules.json")!, Encoding.UTF8);
        return r.ReadToEnd();
    }

    /// <summary>It fails only for a token that is not complete, never because Kestiro is not reachable.</summary>
    public Protector(string url, string token, string mode, string cacheFile, byte[][]? ruleKeys = null)
    {
        var rules = new Rules(BuiltInRules());
        state = new State(rules, Config.Start(mode), new Calls(rules));
        this.ruleKeys = ruleKeys ?? [Convert.FromBase64String(ReleaseKey)];
        this.url = url.TrimEnd('/');
        cache = cacheFile.Length == 0 ? null : Path.GetFullPath(cacheFile);
        loud = Setting("KESTIRO_APP_LOG").Length > 0;
        connected = token.Length > 0;
        if (!connected) return;
        (tokenId, tokenSecret, settingsKey) = ReadToken(token);
        if (this.url.Length == 0) throw new ArgumentException("set KESTIRO_APP_URL to the address Kestiro listens on");
        web = new HttpClient(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, UseCookies = false, ConnectTimeout = TimeSpan.FromSeconds(5) })
        {
            Timeout = TimeSpan.FromSeconds(40),
            MaxResponseContentBufferSize = 8 << 20,
        };
        LoadCache();
    }

    public static (string Id, string Secret, byte[] Key) ReadToken(string token)
    {
        string[] p = token.Split('.');
        if (p.Length != 4 || p[0] != "kapp1" || p[1].Length == 0 || p[2].Length == 0 || p[3].Length != 64 || !p[3].All(char.IsAsciiHexDigit))
        {
            throw new ArgumentException("the Kestiro app token is not complete");
        }
        return (p[1], p[2], Convert.FromHexString(p[3]));
    }

    public void Start()
    {
        if (!connected) return;
        Run("kestiro-settings", Follow);
        Run("kestiro-events", Send);
        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            closed = true;
            Flush(true);
        };
    }

    private static void Run(string name, Action a) => new Thread(() => a()) { IsBackground = true, Name = name }.UnsafeStart();

    public void Log(string s)
    {
        if (loud) Console.Error.WriteLine("kestiro: " + s);
    }

    public Config Config => state.Config;

    public long RulesVersion => state.Rules.Version;

    // The connection --------------------------------------------------------------------------------------------------

    private void LoadCache()
    {
        if (cache == null || !File.Exists(cache)) return;
        try
        {
            using JsonDocument d = JsonDocument.Parse(File.ReadAllBytes(cache));
            Apply(d.RootElement);
        }
        catch (Exception e)
        {
            Log("the saved settings were not used: " + e.Message);
        }
    }

    private void SaveCache()
    {
        if (cache == null) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(cache)!);
            string tmp = $"{cache}.{Environment.ProcessId}";
            var o = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows()) o.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var f = new FileStream(tmp, o)) JsonSerializer.Serialize(f, kept);
            File.Move(tmp, cache, true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Log("the settings could not be saved: " + e.Message);
        }
    }

    /// <summary>Checks and takes over new settings and rules. An older version is never accepted.</summary>
    public void Apply(JsonElement answer)
    {
        (Rules rules, Config config, Calls calls) = state;
        if (answer.Get("rules") is { } re)
        {
            Rules r = Config.OpenRules(re, ruleKeys);
            if (r.Version > rules.Version) (rules, calls) = (r, new Calls(r));
            kept["rules"] = re.Clone();
        }
        if (answer.Get("config") is { } ce)
        {
            Config c = Config.OpenConfig(ce, settingsKey);
            if (c.App.Length > 0 && c.App != tokenId) throw new CryptographicException("the settings are for another app");
            if (c.Version >= config.Version) config = c;
            kept["config"] = ce.Clone();
        }
        state = new State(rules, config, calls);
    }

    private (int Status, string Text) Ask(HttpMethod method, string path, byte[]? body, int seconds)
    {
        using var m = new HttpRequestMessage(method, url + path);
        m.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokenId + "." + tokenSecret);
        m.Headers.TryAddWithoutValidation("Kestiro-Library", "dotnet/" + Version);
        if (body != null)
        {
            m.Content = new ByteArrayContent(body);
            m.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        }
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
        using HttpResponseMessage r = web!.Send(m, limit.Token);
        using var s = new StreamReader(r.Content.ReadAsStream(limit.Token), Encoding.UTF8);
        return ((int)r.StatusCode, s.ReadToEnd());
    }

    /// <summary>Keeps one waiting request open to Kestiro, so a new mode or Stop agents arrives at once.</summary>
    private void Follow()
    {
        int wait = 1000;
        bool first = true;
        while (!closed)
        {
            try
            {
                string q = first ? "after=0&wait=0" : string.Create(CultureInfo.InvariantCulture, $"after={state.Config.Version}&wait=25");
                (int status, string text) = Ask(HttpMethod.Get, string.Create(CultureInfo.InvariantCulture, $"/v1/app/config?{q}&rules_after={state.Rules.Version}"), null, 39);
                if (status == 200)
                {
                    using JsonDocument d = JsonDocument.Parse(text);
                    Apply(d.RootElement);
                    SaveCache();
                }
                else if (status != 204) throw new IOException("answer " + status);
                first = false;
                wait = 1000;
                Volatile.Write(ref lastOk, Stopwatch.GetTimestamp());
            }
            catch (Exception e)
            {
                if (closed) return;
                Log("could not read the settings: " + e.Message);
                Thread.Sleep(wait);
                wait = Math.Min(2 * wait, 15000);
            }
        }
    }

    private readonly List<Dictionary<string, object?>> batch = [];
    private long lastStats;

    private void Send()
    {
        while (!closed)
        {
            arrived.Wait(500);
            if (!Flush(false)) Thread.Sleep(500);
        }
    }

    /// <summary>Posts events in small batches. Events wait in memory while Kestiro is away; when there are too many, new ones are counted and dropped.</summary>
    private bool Flush(bool last)
    {
        if (!connected || !Monitor.TryEnter(batch, last ? 2000 : -1)) return true;
        try
        {
            while (batch.Count < 200 && events.TryDequeue(out Dictionary<string, object?>? e)) batch.Add(e);
            if (batch.Count == 0 && !last && lastStats != 0 && Stopwatch.GetElapsedTime(lastStats).TotalSeconds < 15) return true;
            byte[] b = JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object?>
            {
                ["library"] = "dotnet/" + Version, ["pid"] = Environment.ProcessId, ["program"] = Text.Clip(AppDomain.CurrentDomain.FriendlyName, 100),
                ["dropped"] = Volatile.Read(ref dropped), ["requests"] = Volatile.Read(ref requests), ["calls"] = Volatile.Read(ref callCount),
                ["blocked"] = Volatile.Read(ref blocked), ["micros"] = Volatile.Read(ref micros), ["events"] = batch,
            });
            if (Ask(HttpMethod.Post, "/v1/app/events", b, last ? 2 : 5).Status >= 500) return false;
            batch.Clear();
            lastStats = Stopwatch.GetTimestamp();
            return true;
        }
        catch (Exception e)
        {
            Log("events could not be sent: " + e.Message);
            return false;
        }
        finally
        {
            Monitor.Exit(batch);
        }
    }

    // Decisions -------------------------------------------------------------------------------------------------------

    /// <summary>Blocking falls back to watching when Kestiro has been away longer than the customer allows.</summary>
    private bool Lost(Config c) => connected && c.OnLoss == "monitor" && Stopwatch.GetElapsedTime(Volatile.Read(ref lastOk)).TotalSeconds > c.LossAfter;

    /// <summary>Records hits and returns the event of the first one that blocks.</summary>
    private Dictionary<string, object?>? Decide(State st, WebRequestInfo rq, string call, IEnumerable<Hit> hits)
    {
        Dictionary<string, object?>? stop = null;
        bool lost = Lost(st.Config);
        foreach (Hit h in hits)
        {
            string m = h.TempRule.Length > 0 ? h.MonitorOnly ? "monitor" : "block" : st.Config.ModeFor(rq.Method, rq.Path, call, h.Rule, h.Category);
            if (m == "off") continue;
            bool block = m == "block" && !h.MonitorOnly && !lost;
            string name = Text.Lower(h.Name);
            var e = new Dictionary<string, object?>
            {
                ["id"] = "evt_" + Text.Lower(Convert.ToHexString(RandomNumberGenerator.GetBytes(9))),
                ["at"] = DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", CultureInfo.InvariantCulture),
                ["rule"] = h.Rule, ["category"] = h.Category, ["severity"] = h.Severity, ["title"] = h.Title, ["action"] = block ? "blocked" : "logged", ["mode"] = m,
                ["call"] = call, ["method"] = rq.Method, ["host"] = rq.Host, ["path"] = rq.Path, ["where"] = h.Where, ["param"] = h.Name,
                ["sample"] = Hidden.Any(name.Contains) ? "[hidden]" : h.Sample, ["client_ip"] = rq.ClientIp, ["user_agent"] = Text.Clip(rq.UserAgent, 300),
                ["agent_id"] = rq.AgentId, ["session_id"] = rq.SessionId, ["user"] = rq.User ?? rq.SignedIn() ?? "", ["credential"] = rq.Credential,
                ["request_id"] = rq.Id, ["temp_rule"] = h.TempRule,
            };
            // One request often opens the same file or sends the same statement twice. That is one event.
            Dictionary<string, object?>? same = rq.Remember(h, e);
            if (same != null)
            {
                if (stop == null && same["action"] is "blocked") stop = same;
                continue;
            }
            if (block)
            {
                Interlocked.Increment(ref blocked);
                stop ??= e;
            }
            if (!connected) continue;
            if (events.Count >= 1000) Interlocked.Increment(ref dropped);
            else
            {
                events.Enqueue(e);
                arrived.Release();
            }
        }
        return stop;
    }

    public bool AgentStopped(WebRequestInfo rq) => rq.AgentId.Length > 0 && (state.Config.Stopped || state.Config.StoppedAgents.Contains(rq.AgentId));

    private void Spent(long start) => Interlocked.Add(ref micros, (long)Stopwatch.GetElapsedTime(start).TotalMicroseconds);

    /// <summary>Checks the values of a request and returns the event that stops it, or null.</summary>
    public Dictionary<string, object?>? Request(WebRequestInfo rq, IReadOnlyList<Input> inputs, bool count)
    {
        State st = state;
        if (st.Config.Off) return null;
        long start = Stopwatch.GetTimestamp();
        List<Hit> hits = [.. st.Config.MatchTemp(st.Rules, rq.Method, rq.Path, inputs, DateTimeOffset.UtcNow), .. st.Rules.Scan(inputs)];
        Dictionary<string, object?>? stop = hits.Count == 0 ? null : Decide(st, rq, "", hits);
        if (count) Interlocked.Increment(ref requests);
        Spent(start);
        return stop;
    }

    /// <summary>Looks at one dangerous call made while a request is handled and returns the event that stops it, or null.</summary>
    public Dictionary<string, object?>? Call(WebRequestInfo rq, Call c)
    {
        State st = state;
        if (st.Config.Off) return null;
        long start = Stopwatch.GetTimestamp();
        Hit? h = st.Calls.Check(rq.Inputs(), c with { AllowHosts = st.Config.AllowHosts });
        Dictionary<string, object?>? stop = h == null ? null : Decide(st, rq, c.Kind, [h]);
        Interlocked.Increment(ref callCount);
        Spent(start);
        return stop;
    }

    /// <summary>Reports whether a request value named this host.</summary>
    public static bool Chose(WebRequestInfo rq, string host)
    {
        string h = Text.Lower(host);
        return rq.Inputs().Any(x => x.Value.Length > 1 && Calls.HostFrom(Text.Lower(x.Value), h));
    }
}
