// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Kestiro.Protect;

/// <summary>The signed set of choices a customer made in Kestiro.</summary>
internal sealed class Config
{
    public const string Format = "kestiro-app-config/1";

    /// <summary>Modes for one route and everything below it.</summary>
    private sealed record Route(string Path, string Method, string Mode, Dictionary<string, string> Calls);

    /// <summary>A temporary block rule that stands in for a fix.</summary>
    private sealed record Temp(string Id, string Title, string Attack, string Method, string Path, string Match, string Param, string Mode, Regex? Allow, DateTimeOffset? Until);

    public readonly long Version;
    public readonly string App;
    public readonly List<string> AllowHosts, StoppedAgents;
    public readonly int MaxBody, LossAfter;
    public readonly string OnLoss;
    public readonly bool Stopped, Off;
    private readonly string mode;
    private readonly Dictionary<string, string> calls, rules;
    private readonly List<Route> routes;
    private readonly List<Temp> temps;

    public Config(string text)
    {
        using JsonDocument doc = JsonDocument.Parse(text);
        JsonElement d = doc.RootElement;
        if (d.Str("format") != Format) throw new InvalidDataException("read settings: unknown format");
        Version = d.Num("version");
        App = d.Str("app");
        mode = d.Str("mode") is "block" or "off" ? d.Str("mode") : "monitor";
        calls = d.Texts("calls");
        rules = d.Texts("rules");
        AllowHosts = d.Strings("allow_hosts");
        StoppedAgents = d.Strings("stopped_agents");
        MaxBody = d.Num("max_body") > 0 ? (int)Math.Min(d.Num("max_body"), 64 << 20) : 1 << 20;
        OnLoss = d.Str("on_loss");
        LossAfter = d.Num("loss_after") > 0 ? (int)Math.Min(d.Num("loss_after"), int.MaxValue) : 60;
        Stopped = d.Yes("stopped");
        Off = d.Yes("off");
        routes = d.List("routes").Select(x => new Route(x.Str("path"), x.Str("method"), x.Str("mode"), x.Texts("calls"))).ToList();
        temps = d.List("temp_rules").Select(x => new Temp(x.Str("id"), x.Str("title"), x.Str("attack"), x.Str("method"), x.Str("path"), x.Str("path_match"),
            x.Str("param"), x.Str("mode"), x.Str("allow_pattern").Length > 0 ? Text.Pattern("^(?:" + x.Str("allow_pattern") + ")$") : null,
            x.Str("expires_at").Length > 0 ? DateTimeOffset.Parse(x.Str("expires_at"), CultureInfo.InvariantCulture) : null)).ToList();
    }

    public static Config Start(string mode) => new(JsonSerializer.Serialize(new Dictionary<string, string> { ["format"] = Format, ["mode"] = mode }));

    private static string Cut(string s) => s.Ends("/") ? s[..^1] : s;

    private static bool Same(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    private static bool Covers(string route, string path)
    {
        string r = Cut(route);
        return r.Length == 0 || route == path || path == r || path.Starts(r + "/");
    }

    /// <summary>
    /// The mode for a rule on a route. call is empty for a check of the request itself. The most specific choice wins:
    /// this kind of call on this route, the route, this kind of call, the rule, its category, then the default. Turning
    /// a kind of call off applies everywhere except where a route says otherwise for that same kind.
    /// </summary>
    public string ModeFor(string method, string path, string call, string rule, string category)
    {
        if (Off) return "off";
        string routeMode = "", routeCall = "";
        int bestMode = -1, bestCall = -1;
        foreach (Route r in routes)
        {
            if (r.Method.Length > 0 && !Same(r.Method, method) || !Covers(r.Path, path)) continue;
            if (r.Mode.Length > 0 && r.Path.Length > bestMode) (routeMode, bestMode) = (r.Mode, r.Path.Length);
            if (call.Length > 0 && r.Calls.GetValueOrDefault(call, "") is { Length: > 0 } m && r.Path.Length > bestCall) (routeCall, bestCall) = (m, r.Path.Length);
        }
        if (routeCall.Length > 0) return routeCall;
        string own = call.Length == 0 ? "" : calls.GetValueOrDefault(call, "");
        if (own == "off") return "off";
        foreach (string m in new[] { routeMode, own, rules.GetValueOrDefault(rule, ""), rules.GetValueOrDefault(category, "") }) if (m.Length > 0) return m;
        return mode;
    }

    private static bool NamesParam(string name, string param)
    {
        string n = Text.Lower(name), p = Text.Lower(param);
        return n == p || n.Ends("." + p);
    }

    /// <summary>The temporary block rules the request breaks.</summary>
    public List<Hit> MatchTemp(Rules r, string method, string path, IReadOnlyList<Input> inputs, DateTimeOffset now)
    {
        var o = new List<Hit>();
        foreach (Temp t in temps)
        {
            if (t.Mode == "off" || t.Until != null && now >= t.Until || t.Method.Length > 0 && !Same(t.Method, method)) continue;
            if (t.Match == "exact" ? path != t.Path && path != Cut(t.Path) : !Covers(t.Path, path)) continue;
            var h = new Hit("temporary:" + t.Id, "temporary_rule", "high", t.Title, t.Mode != "block") { TempRule = t.Id };
            if (t.Attack == "all")
            {
                o.Add(h with { Where = "path" });
                continue;
            }
            if (t.Param.Length == 0)
            {
                Hit? m = r.Scan(inputs).Find(m => m.Category == t.Attack);
                if (m != null) o.Add(h with { Where = m.Where, Name = m.Name, Sample = m.Sample });
                continue;
            }
            foreach (Input x in inputs)
            {
                if (x.Where is "header" or "path" or "query_name" or "body" || !NamesParam(x.Name, t.Param)) continue;
                bool bad = t.Allow != null && !t.Allow.IsMatch(x.Value);
                if (!bad)
                {
                    Rules.Norm n = r.Normalize(x.Value);
                    if (r.Strict.TryGetValue(t.Attack, out (string Form, Regex Re) s)) bad = s.Re.IsMatch(n.Form(s.Form)) || t.Attack == "path_traversal" && n.HadNul;
                    else if (t.Attack == "server_side_request_forgery") bad = r.Address(x.Name, n.Decoded).Length > 0;
                }
                if (bad)
                {
                    o.Add(h.At(x, x.Value));
                    break;
                }
            }
        }
        return o;
    }

    // Signed files ----------------------------------------------------------------------------------------------------

    /// <summary>Checks the signature. The purpose is part of what is signed, so rules can never be passed off as settings.</summary>
    private static string Open(JsonElement envelope, string purpose, IEnumerable<byte[]> keys)
    {
        byte[] b = Convert.FromBase64String(envelope.Str("payload")), sig = Convert.FromBase64String(envelope.Str("sig"));
        byte[] signed = [.. Encoding.UTF8.GetBytes(purpose + "\n"), .. b];
        if (!keys.Any(k => Ed25519.Verify(k, signed, sig))) throw new CryptographicException("the signature does not match");
        return Encoding.UTF8.GetString(b);
    }

    public static Config OpenConfig(JsonElement envelope, byte[] key) => new(Open(envelope, Format, [key]));

    public static Rules OpenRules(JsonElement envelope, IEnumerable<byte[]> keys) => new(Open(envelope, Rules.Format, keys));
}

/// <summary>Checks Ed25519 signatures (RFC 8032). .NET 8 has no class for them.</summary>
internal static class Ed25519
{
    private static readonly BigInteger P = (BigInteger.One << 255) - 19;
    private static readonly BigInteger L = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493", CultureInfo.InvariantCulture);
    private static readonly BigInteger D = Mod(-121665 * Inverse(121666));
    private static readonly BigInteger RootOfMinusOne = BigInteger.ModPow(2, (P - 1) / 4, P);
    private static readonly Point Base = Decode(Convert.FromHexString("5866666666666666666666666666666666666666666666666666666666666666"))!.Value;

    private readonly record struct Point(BigInteger X, BigInteger Y, BigInteger Z, BigInteger T);

    private static BigInteger Mod(BigInteger a)
    {
        BigInteger r = a % P;
        return r.Sign < 0 ? r + P : r;
    }

    private static BigInteger Inverse(BigInteger a) => BigInteger.ModPow(Mod(a), P - 2, P);

    private static Point Add(Point p, Point q)
    {
        BigInteger a = Mod((p.Y - p.X) * (q.Y - q.X)), b = Mod((p.Y + p.X) * (q.Y + q.X)), c = Mod(2 * p.T * Mod(q.T * D)), d = Mod(2 * p.Z * q.Z);
        BigInteger e = b - a, f = d - c, g = d + c, h = b + a;
        return new Point(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h));
    }

    private static Point Times(BigInteger n, Point p)
    {
        var q = new Point(0, 1, 1, 0);
        for (; n > 0; n >>= 1, p = Add(p, p)) if (!n.IsEven) q = Add(q, p);
        return q;
    }

    private static Point? Decode(ReadOnlySpan<byte> b)
    {
        byte[] c = b.ToArray();
        bool odd = (c[31] & 0x80) != 0;
        c[31] &= 0x7f;
        var y = new BigInteger(c, true);
        if (y >= P) return null;
        BigInteger x2 = Mod((y * y - 1) * Inverse(D * y * y + 1)), x = BigInteger.ModPow(x2, (P + 3) / 8, P);
        if (Mod(x * x - x2) != 0) x = Mod(x * RootOfMinusOne);
        if (Mod(x * x - x2) != 0 || x.IsZero && odd) return null;
        if (x.IsEven == odd) x = P - x;
        return new Point(x, y, 1, Mod(x * y));
    }

    public static bool Verify(byte[] key, byte[] message, byte[] sig)
    {
        if (key.Length != 32 || sig.Length != 64) return false;
        Point? a = Decode(key), r = Decode(sig.AsSpan(0, 32));
        var s = new BigInteger(sig.AsSpan(32), true);
        if (a == null || r == null || s >= L) return false;
        BigInteger h = new BigInteger(SHA512.HashData([.. sig[..32], .. key, .. message]), true) % L;
        Point x = Times(s, Base), y = Add(r.Value, Times(h, a.Value));
        return Mod(x.X * y.Z - y.X * x.Z).IsZero && Mod(x.Y * y.Z - y.Y * x.Z).IsZero;
    }
}
