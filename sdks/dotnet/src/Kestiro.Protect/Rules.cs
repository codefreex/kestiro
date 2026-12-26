// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
using System.Collections.Concurrent;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Kestiro.Protect;

/// <summary>One value taken from a request. Where is path, query, query_name, form, json, multipart, multipart_filename, cookie, header or body.</summary>
internal sealed record Input(string Where, string Name, string Value);

/// <summary>A rule that matched.</summary>
internal sealed record Hit(string Rule, string Category, string Severity, string Title, bool MonitorOnly)
{
    public string Where { get; init; } = "";
    public string Name { get; init; } = "";
    public string Sample { get; init; } = "";
    public string TempRule { get; init; } = "";

    public Hit At(Input i, string sample) => this with { Where = i.Where, Name = i.Name, Sample = Protect.Text.Clip(sample, 200) };
}

/// <summary>One dangerous call the app is about to make. Kind is sql, shell, file, web, deserialize or template.</summary>
internal sealed record Call(string Kind, string Text)
{
    public IReadOnlyList<string> Args { get; init; } = [];
    public string Dialect { get; init; } = "";
    public string Platform { get; init; } = "";
    public string Format { get; init; } = "";
    public IReadOnlyList<string> Resolved { get; init; } = [];
    public IReadOnlyList<string> AllowHosts { get; init; } = [];
}

/// <summary>Reads the parts of a JSON document that may be missing.</summary>
internal static class Json
{
    public static JsonElement? Get(this JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out JsonElement v) && v.ValueKind != JsonValueKind.Null ? v : null;

    public static string Str(this JsonElement e, string name) => e.Get(name) is { ValueKind: JsonValueKind.String } v ? v.GetString()! : "";

    public static long Num(this JsonElement e, string name) => e.Get(name) is { ValueKind: JsonValueKind.Number } v ? (long)v.GetDouble() : 0;

    public static bool Yes(this JsonElement e, string name) => e.Get(name)?.ValueKind == JsonValueKind.True;

    public static IEnumerable<JsonElement> List(this JsonElement e, string name) => e.Get(name) is { ValueKind: JsonValueKind.Array } v ? v.EnumerateArray() : [];

    public static List<string> Strings(this JsonElement e, string name) =>
        e.List(name).Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!).ToList();

    public static IEnumerable<JsonProperty> Map(this JsonElement e, string name) => e.Get(name) is { ValueKind: JsonValueKind.Object } v ? v.EnumerateObject() : [];

    public static Dictionary<string, string> Texts(this JsonElement e, string name) =>
        e.Map(name).Where(p => p.Value.ValueKind == JsonValueKind.String).ToDictionary(p => p.Name, p => p.Value.GetString()!);
}

/// <summary>
/// The request checks every Kestiro library shares. The rules come from sdks/spec/rules.json, and the shared cases in
/// sdks/spec prove that every language gives the same answers.
/// </summary>
internal sealed class Rules
{
    public const string Format = "kestiro-app-rules/1";

    /// <summary>One value in the forms the rules read.</summary>
    internal sealed record Norm(string Decoded, string Lower, string Sql, string Compact, string Path, bool HadNul)
    {
        public string Form(string name) => name switch { "sql" => Sql, "compact" => Compact, "path" => Path, "decoded" => Decoded, _ => Lower };
    }

    private sealed record RequestRule(Hit Hit, string Check, string Form, HashSet<string> In, HashSet<string> Headers, List<string> Needs, List<Regex> Re, Regex? Also);

    public readonly long Version;
    public readonly int MaxInputs;
    public readonly Dictionary<string, Hit> Calls = [];
    public readonly Dictionary<string, Regex> Patterns = [];
    public readonly Dictionary<string, (string Form, Regex Re)> Strict = [];
    private readonly int maxValue, maxTotal;
    private readonly Dictionary<string, string> entities;
    private readonly List<RequestRule> request = [];
    private readonly Dictionary<string, List<string>> lists = [];
    private readonly Dictionary<string, HashSet<string>> sets = [];
    private readonly Regex? sensitive;

    // Browsers send the same headers with every request. Header values that matched nothing are checked once.
    private readonly ConcurrentDictionary<(string, string), bool> clean = new();
    private int cleanCount;

    public Rules(string text)
    {
        using JsonDocument doc = JsonDocument.Parse(text);
        JsonElement d = doc.RootElement;
        if (d.Str("format") != Format) throw new InvalidDataException("read rules: unknown format");
        JsonElement limits = d.Get("limits") ?? d;
        Version = d.Num("version");
        maxValue = (int)limits.Num("value");
        maxTotal = (int)limits.Num("total");
        MaxInputs = (int)limits.Num("inputs");
        if (!d.List("request").Any() || !d.List("calls").Any() || maxValue <= 0 || maxTotal <= 0) throw new InvalidDataException("read rules: the file is not complete");
        entities = d.Texts("entities");
        foreach (JsonProperty p in d.Map("lists"))
        {
            List<string> l = p.Value.EnumerateArray().Select(x => x.GetString()!).ToList();
            lists[p.Name] = l;
            sets[p.Name] = [.. l];
        }
        foreach ((string k, string v) in d.Texts("patterns")) Patterns[k] = Text.Pattern(v);
        foreach (JsonProperty p in d.Map("strict")) Strict[p.Name] = (p.Value.Str("form"), Text.Pattern(p.Value.Str("re")));
        foreach (JsonElement c in d.List("calls")) Calls[c.Str("id")] = HitOf(c);
        foreach (JsonElement q in d.List("request"))
        {
            var r = new RequestRule(HitOf(q), q.Str("check"), q.Str("form"), [.. q.Strings("in")], [.. q.Strings("headers")], q.Strings("needs"),
                q.Strings("re").Select(Text.Pattern).ToList(), q.Str("also").Length > 0 ? Text.Pattern(q.Str("also")) : null);
            if (r.Hit.Rule == "traversal.sensitive_file" && r.Re.Count > 0) sensitive = r.Re[0];
            request.Add(r);
        }
    }

    private static Hit HitOf(JsonElement e) => new(e.Str("id"), e.Str("category"), e.Str("severity"), e.Str("title"), e.Yes("monitor_only"));

    public bool Has(string set, string v) => sets.TryGetValue(set, out HashSet<string>? s) && s.Contains(v);

    public List<string> List(string name) => lists.TryGetValue(name, out List<string>? l) ? l : [];

    public bool SensitiveFile(string p) => sensitive != null && sensitive.IsMatch(Text.Lower(p));

    private static readonly Regex Entity = new("&(?:#([0-9]{1,7});?|#[xX]([0-9a-fA-F]{1,6});?|([A-Za-z]{2,8});)", RegexOptions.CultureInvariant);

    private string Unescape(string s) => !s.Contains('&') ? s : Entity.Replace(s, m =>
    {
        if (m.Groups[3].Success) return entities.TryGetValue(Text.Lower(m.Groups[3].Value), out string? to) ? to : m.Value;
        int v = m.Groups[1].Success ? int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture) : Convert.ToInt32(m.Groups[2].Value, 16);
        return v is < 0xd800 or (> 0xdfff and <= 0x10ffff) ? char.ConvertFromUtf32(v) : m.Value;
    });

    public Norm Normalize(string s)
    {
        s = Text.Clip(s, maxValue);
        string d = s;
        for (int i = 0; i < 3; i++)
        {
            string next = Unescape(Text.FoldWide(Text.PercentDecode(d)));
            if (next == d) break;
            d = next;
        }
        bool nul = d.Contains('\0') || s.Contains("%00");
        if (nul) d = d.Replace("\0", "", StringComparison.Ordinal);
        string low = Text.Lower(d), lower = Text.Collapse(low);
        return new Norm(d, lower, lower.Contains("/*") ? Text.Collapse(Text.StripSqlComments(lower)) : lower, Text.Compact(low), low.Replace('\\', '/'), nul);
    }

    /// <summary>Runs the request rules over the inputs.</summary>
    public List<Hit> Scan(IReadOnlyList<Input> inputs)
    {
        var hits = new List<Hit>();
        int total = 0;
        for (int i = 0; i < inputs.Count && i < MaxInputs && total < maxTotal; i++)
        {
            Input x = inputs[i];
            if (x.Value.Length == 0 || Text.Plain(x.Value)) continue;
            total += Math.Min(x.Value.Length, maxValue);
            bool header = x.Where == "header", keep = header && x.Value.Length < 512;
            if (keep && clean.ContainsKey((x.Name, x.Value))) continue;
            int before = hits.Count;
            Norm? n = null;
            foreach (RequestRule q in request)
            {
                if (header ? !q.Headers.Contains("*") && !q.Headers.Contains(x.Name) : !q.In.Contains(x.Where)) continue;
                n ??= Normalize(x.Value);
                string? m = Match(q, x, n);
                if (m != null) hits.Add(q.Hit.At(x, m));
            }
            if (keep && hits.Count == before && clean.TryAdd((x.Name, x.Value), true) && Interlocked.Increment(ref cleanCount) > 2000)
            {
                clean.Clear();
                cleanCount = 0;
            }
        }
        return hits;
    }

    private string? Match(RequestRule q, Input x, Norm n)
    {
        string text = n.Form(q.Form);
        // Most values hold none of the text a rule needs, so this short test saves the pattern.
        if (q.Needs.Count > 0 && !q.Needs.Exists(s => text.Contains(s))) return null;
        switch (q.Check)
        {
            case "":
                foreach (Regex p in q.Re)
                {
                    Match m = p.Match(text);
                    if (m.Success) return q.Also == null || q.Also.IsMatch(text) ? m.Value : null;
                }
                return null;
            case "sql_tautology": return Tautology(n.Sql);
            case "null_byte": return n.HadNul ? "%00" : null;
            case "command_chain": return CommandChain(n.Decoded);
            case "command_substitution": return Substitution(n.Decoded);
            case "scanner_agent": return List("scanner_agents").Find(s => n.Lower.Contains(s));
            default:
                string kind = Address(x.Name, n.Decoded);
                return kind.Length > 0 && q.Check == "address_" + kind ? Text.Clip(n.Decoded.Trim(), 80) : null;
        }
    }

    private static bool Quoted(string s) => s[0] is '\'' or '"';

    private static readonly Regex Decimal = new("\\A-?[0-9]+(?:\\.[0-9]+)?\\z", RegexOptions.CultureInvariant);

    private static double? Number(string s) => Decimal.IsMatch(s) ? double.Parse(s, CultureInfo.InvariantCulture) : null;

    private string? Tautology(string s)
    {
        Match m = Patterns["sql_comparison"].Match(s);
        for (int i = 0; i < 8 && m.Success; i++, m = m.NextMatch())
        {
            string a = m.Groups[1].Value, op = m.Groups[2].Value, b = m.Groups[3].Value;
            string l = Quoted(a) ? a[1..^1] : a, x = Quoted(b) ? b[1..^1] : b;
            bool ll = Quoted(a) || Number(a) != null, xl = Quoted(b) || Number(b) != null;
            if (op is "=" or "like")
            {
                if (l == x && ll == xl) return m.Value;
            }
            else if (op is "<>" or "!=")
            {
                if (ll && xl && l != x) return m.Value;
            }
            else
            {
                double? p = Number(l), q = Number(x);
                if (p != null && q != null && (op == ">" && p > q || op == "<" && p < q || op == ">=" && p >= q || op == "<=" && p <= q)) return m.Value;
            }
        }
        return null;
    }

    public static string CommandWord(string w)
    {
        w = w.Trim('"', '\'');
        w = w[(Math.Max(w.LastIndexOf('/'), w.LastIndexOf('\\')) + 1)..];
        return w.Ends(".exe") ? w[..^4] : w;
    }

    private static readonly Regex Ipv4ish = new("\\A[0-9]{1,3}(?:\\.[0-9]{1,3}){3}(?::[0-9]+)?\\z", RegexOptions.CultureInvariant);
    private static readonly Regex FileExt = new("\\.[a-z0-9]{1,5}\\z", RegexOptions.CultureInvariant);
    private static readonly Regex Domainish = new("\\A[a-z0-9-]+(?:\\.[a-z0-9-]+)+(?::[0-9]+)?\\z", RegexOptions.CultureInvariant);
    private static readonly Regex Signed = new("\\A[+-]?[0-9]+\\z", RegexOptions.CultureInvariant);

    private static string FirstWord(string s)
    {
        int i = Text.IndexOfAny(s, " \t;|&`\n\r)$<>");
        return i < 0 ? s : s[..i];
    }

    private bool LooksArgument(string cmd, string arg) => arg.Length > 0 && ("-/~$\\%><`".Contains(arg[0]) || arg.Contains('/') || Ipv4ish.IsMatch(arg)
        || Has("number_commands", cmd) && Signed.IsMatch(arg) || Has("file_commands", cmd) && FileExt.IsMatch(arg) || Has("net_commands", cmd) && Domainish.IsMatch(arg));

    private string? CommandChain(string decoded)
    {
        string s = Text.Lower(decoded).Replace('\r', '\n').Replace('\t', ' ');
        for (int i = 0; i < s.Length; i++)
        {
            if (!";|&\n`".Contains(s[i])) continue;
            string rest = Text.TrimLeft(Text.TrimLeft(s[(i + 1)..], "|&;"), " ");
            if (rest.Starts("sudo ")) rest = Text.TrimLeft(rest[5..], " ");
            string w = FirstWord(rest), tok = CommandWord(w);
            if (tok.Length == 0) continue;
            string after = rest[w.Length..];
            if (Has("no_arg_commands", tok))
            {
                string a = Text.TrimLeft(after, " ");
                if (a.Length == 0 || ";|&#`\n)-".Contains(a[0])) return Text.Clip(s[i..], 60);
            }
            if (Has("arg_commands", tok) && LooksArgument(tok, FirstWord(Text.TrimLeft(after, " \t")))) return Text.Clip(s[i..], 60);
        }
        return null;
    }

    private string? Substitution(string decoded)
    {
        Match m = Patterns["shell_substitution"].Match(Text.Lower(decoded));
        for (int i = 0; i < 4 && m.Success; i++, m = m.NextMatch())
        {
            string tok = m.Groups[1].Length > 0 ? m.Groups[1].Value : m.Groups[2].Value;
            if (tok.Length == 0) return m.Value;
            string t = CommandWord(tok);
            if (Has("no_arg_commands", t) || Has("arg_commands", t) || tok.Starts("/")) return m.Value;
        }
        return null;
    }

    public static readonly Regex Scheme = new("\\A([a-z][a-z0-9+.\\-]{1,15}):", RegexOptions.CultureInvariant);
    private static readonly Regex Hostish = new("\\A(?:\\[[0-9a-f:.]+\\]|[a-z0-9.\\-]+)(?::[0-9]{1,5})?(?:[/?#]|\\z)", RegexOptions.CultureInvariant);

    /// <summary>Sorts a host name without looking it up: metadata, internal or "".</summary>
    public string HostClass(string host)
    {
        string h = Text.Lower(host.Trim());
        if (h.Ends(".")) h = h[..^1];
        if (h.Ends("]")) h = h[..^1];
        if (h.Starts("[")) h = h[1..];
        int p = h.IndexOf('%');
        if (p >= 0) h = h[..p];
        if (h.Length == 0) return "";
        if (Net.MetadataHosts.Contains(h)) return "metadata";
        if (List("loopback_names").Exists(n => h == n || h.Ends("." + n))) return "internal";
        foreach (string d in List("wildcard_dns"))
        {
            if (!h.Ends("." + d)) continue;
            string[] parts = h[..(h.Length - d.Length - 1)].Split(['.', '-'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 4) h = string.Join('.', parts[^4..]);
        }
        byte[]? a = Net.Ip(h) ?? Net.Loose(h);
        return a != null ? Net.Kind(a) : List("internal_suffixes").Exists(h.Ends) ? "internal" : "";
    }

    private bool FetchName(string name)
    {
        string n = Text.Lower(name);
        return n.Ends("url") || n.Ends("uri") || List("fetch_names").Exists(f => n == f || n.Ends("_" + f) || n.Ends("-" + f) || n.Ends("." + f) || n.Starts(f + "_"));
    }

    /// <summary>Looks for an internal address in a request value: metadata, scheme, internal or "".</summary>
    public string Address(string name, string decoded)
    {
        string v = decoded.Trim();
        if (v.Length is 0 or > 4096) return "";
        string lv = Text.Lower(v.Replace('\\', '/')), host;
        Match m = Scheme.Match(lv);
        string scheme = m.Groups[1].Value;
        if (scheme.Length > 0 && !Has("dangerous_schemes", scheme) && !Has("web_schemes", scheme))
        {
            string rest = lv[m.Length..];
            if (rest.Length == 0 || !char.IsAsciiDigit(rest[0])) return "";
            scheme = ""; // host:port, not a scheme
        }
        if (scheme.Length > 0 && Has("dangerous_schemes", scheme)) return "scheme";
        if (scheme.Length > 0) host = Net.HostOf(lv);
        else if (lv.Starts("//")) host = Net.HostOf("http:" + lv);
        else if (FetchName(name) && Hostish.IsMatch(lv) && Text.IndexOfAny(lv, ".:[") >= 0) host = Net.HostOf("http://" + lv);
        else return "";
        string kind = HostClass(host);
        return kind == "internal" && Has("redirect_names", Text.Lower(name)) ? "" : kind;
    }
}
