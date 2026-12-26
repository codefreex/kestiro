// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Kestiro.Protect;

/// <summary>What the library remembers while a request is handled.</summary>
internal sealed class WebRequestInfo(string method, string path)
{
    public readonly string Method = method, Path = path.Length == 0 ? "/" : path;
    public string Id = "", Host = "", ClientIp = "", UserAgent = "", AgentId = "", SessionId = "", ContentType = "";
    public string? User;
    public Func<string?> SignedIn = () => null;
    public Dictionary<string, object?>? Credential;
    public long Length = -1;

    /// <summary>The event that stopped this request, when one did.</summary>
    public volatile Dictionary<string, object?>? Stop;

    /// <summary>The last statement that was checked: drivers often pass one text through several calls.</summary>
    public string? LastSql;

    /// <summary>Runs when a call of this request is refused.</summary>
    public Action Stopped = () => { };

    private readonly List<Input> head = [];
    private List<Input>? all;
    private readonly Dictionary<(string, string, string, string), Dictionary<string, object?>> seen = [];
    private readonly MemoryStream body = new();
    private long parsed, read;
    private bool scanned;

    public void Add(string where, string name, string value)
    {
        if (value.Length > 0 && head.Count < 2000) head.Add(new Input(where, name, value));
    }

    public void AddForm(string where, string s) => Form(head, where, s);

    /// <summary>A value that came back from a server the request chose.</summary>
    public void AddLate(Input x)
    {
        lock (seen)
        {
            head.Add(x);
            all?.Add(x);
        }
    }

    /// <summary>Takes one header, in any case.</summary>
    public void Header(string name, string value)
    {
        string n = Text.Lower(name);
        switch (n)
        {
            case "x-request-id": Id = Text.Clip(value, 200); break;
            case "host": Host = value; break;
            case "user-agent": UserAgent = value; break;
            case "x-kestiro-agent-id": AgentId = value; break;
            case "x-kestiro-session-id": SessionId = value; break;
            case "content-type": ContentType = value; break;
            case "content-length": Length = long.TryParse(value, out long len) ? len : -1; break;
            case "cookie":
                foreach (string c in value.Split(';'))
                {
                    int i = c.IndexOf('=');
                    if (i <= 0) continue;
                    string k = c[..i].Trim(), v = c[(i + 1)..].Trim(), l = Text.Lower(k);
                    if (v.Length > 1 && v[0] == '"' && v[^1] == '"') v = v[1..^1];
                    Add("cookie", k, v);
                    if (l.Contains("sess") || l.Contains("auth") || l.Contains("token") || l == "sid" || l.Ends(".sid") || l.Starts(".aspnetcore.identity"))
                    {
                        Credential ??= Used("session", Fingerprint(v), "");
                    }
                }
                break;
        }
        if (n is not ("cookie" or "authorization" or "proxy-authorization")) Add("header", n, value);
    }

    /// <summary>Says which credential a request used, never the credential.</summary>
    public void Authorize(string authorization, string apiKey)
    {
        if (authorization.Length > 0)
        {
            int i = authorization.IndexOf(' ');
            string kind = Text.Lower(i < 0 ? authorization : authorization[..i]), v = i < 0 ? "" : authorization[(i + 1)..].Trim(), who = "";
            if (kind == "bearer")
            {
                string[] p = v.Split('.');
                if (p.Length == 3 && Text.Base64(p[1]) is { } b)
                {
                    try
                    {
                        using JsonDocument d = JsonDocument.Parse(b);
                        who = Text.Clip(d.RootElement.Str("sub"), 100);
                    }
                    catch (Exception e) when (e is JsonException or InvalidOperationException)
                    {
                        // Not a readable token: the fingerprint is enough.
                    }
                }
                Credential = Used(kind, Fingerprint(v), who);
            }
            else if (kind == "basic") Credential = Used(kind, "", Text.Base64(v) is { } b ? Text.Clip(Encoding.UTF8.GetString(b).Split(':')[0], 100) : "");
            else Credential = Used(i < 0 ? "other" : Text.Clip(kind, 20), Fingerprint(authorization), "");
        }
        else if (apiKey.Length > 0) Credential = Used("api_key", Fingerprint(apiKey), "");
    }

    private static Dictionary<string, object?> Used(string kind, string fingerprint, string subject) =>
        new() { ["kind"] = kind, ["fingerprint"] = fingerprint, ["subject"] = subject };

    private static string Fingerprint(string s) => Text.Lower(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)).AsSpan(0, 6)));

    // The body is never read ahead of the app. The library keeps a copy of what the app itself reads.

    /// <summary>Keeps a part of the body the app has just read. Returns true once, when the whole body has been read.</summary>
    public bool Body(ReadOnlySpan<byte> b, int max)
    {
        lock (seen)
        {
            read += b.Length;
            int keep = (int)Math.Min(b.Length, max - body.Length);
            if (keep > 0) body.Write(b[..keep]);
            if (scanned || b.Length > 0 && (Length < 0 || read < Length)) return false;
            scanned = true;
            return body.Length > 0;
        }
    }

    /// <summary>Every value of the request the app has seen so far.</summary>
    public IReadOnlyList<Input> Inputs()
    {
        lock (seen)
        {
            if (all == null || body.Length > parsed)
            {
                parsed = body.Length;
                LastSql = null;
                var o = new List<Input>(head);
                if (parsed > 0) Read(o, ContentType, body.ToArray());
                all = o;
            }
            return all;
        }
    }

    public IReadOnlyList<Input> BodyInputs() => Inputs().Skip(head.Count).ToList();

    private static void Form(List<Input> o, string where, string s)
    {
        foreach (string p in s.Split('&'))
        {
            if (p.Length == 0 || o.Count >= 2000) continue;
            int i = p.IndexOf('=');
            string k = Text.PercentDecode((i < 0 ? p : p[..i]).Replace('+', ' ')), v = i < 0 ? "" : Text.PercentDecode(p[(i + 1)..].Replace('+', ' '));
            Put(o, "query_name", k, k);
            Put(o, where, k, v);
        }
    }

    private static void Put(List<Input> o, string where, string name, string value)
    {
        if (value.Length > 0 && o.Count < 2000) o.Add(new Input(where, name, value));
    }

    private static void Read(List<Input> o, string contentType, byte[] b)
    {
        string ct = Text.Lower(contentType.Split(';')[0].Trim()), text = Encoding.UTF8.GetString(b);
        if (ct == "application/x-www-form-urlencoded") Form(o, "form", text);
        else if (ct == "application/json" || ct.Ends("+json"))
        {
            if (!ReadJson(o, b)) Put(o, "body", "", text);
        }
        else if (ct.Starts("multipart/"))
        {
            Match m = Boundary.Match(contentType);
            if (m.Success) Multipart(o, Encoding.Latin1.GetString(b), m.Groups[1].Value);
        }
        else if (!text.Contains('\0') && Text.Utf8(b) != null)
        {
            string t = text.Trim();
            if (!((t.Starts("{") || t.Starts("[")) && ReadJson(o, b))) Put(o, "body", "", text);
        }
    }

    private const RegexOptions Plain = RegexOptions.CultureInvariant | RegexOptions.IgnoreCase;
    private static readonly Regex Boundary = new("boundary=\"?([^\";]+)\"?", Plain);
    private static readonly Regex NamePart = new("[;\\s]name=\"([^\"]*)\"", Plain);
    private static readonly Regex FilePart = new("filename=\"((?:[^\"\\\\]|\\\\.)*)\"|filename\\*=(?:utf-8'')?([^;\\r\\n]+)", Plain);

    private static void Multipart(List<Input> o, string s, string boundary)
    {
        static string Utf8(string latin1) => Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(latin1));
        foreach (string part in s.Split("--" + boundary, 202).Skip(1).Take(200))
        {
            int j = part.At("\r\n\r\n");
            if (j < 0) continue;
            string h = part[..j], v = Text.Clip(part[(j + 4)..], 65536);
            Match m = NamePart.Match(h), f = FilePart.Match(h);
            string name = m.Success ? Utf8(m.Groups[1].Value) : "";
            if (f.Success) Put(o, "multipart_filename", name, Utf8(f.Groups[1].Success ? f.Groups[1].Value : f.Groups[2].Value));
            else Put(o, "multipart", name, Utf8(v.Ends("\r\n") ? v[..^2] : v));
        }
    }

    private static bool ReadJson(List<Input> o, byte[] b)
    {
        int before = o.Count;
        try
        {
            using JsonDocument d = JsonDocument.Parse(b, new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip });
            Walk(o, d.RootElement, "", 0);
            return true;
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException)
        {
            o.RemoveRange(before, o.Count - before);
            return false;
        }
    }

    private static void Walk(List<Input> o, JsonElement v, string name, int depth)
    {
        if (depth > 32) return;
        switch (v.ValueKind)
        {
            case JsonValueKind.String:
                Put(o, "json", name, v.GetString()!);
                break;
            case JsonValueKind.Array:
                foreach (JsonElement x in v.EnumerateArray()) Walk(o, x, name, depth + 1);
                break;
            case JsonValueKind.Object:
                foreach (JsonProperty p in v.EnumerateObject())
                {
                    Put(o, "query_name", p.Name, p.Name);
                    Walk(o, p.Value, name.Length == 0 ? p.Name : name + "." + p.Name, depth + 1);
                }
                break;
        }
    }

    /// <summary>Keeps the first event for a rule and value, and returns that one when the same thing was seen before.</summary>
    public Dictionary<string, object?>? Remember(Hit h, Dictionary<string, object?> made)
    {
        lock (seen)
        {
            var key = (h.Rule, h.Where, h.Name, h.Sample);
            if (seen.TryGetValue(key, out Dictionary<string, object?>? old)) return old;
            seen[key] = made;
            return null;
        }
    }
}
