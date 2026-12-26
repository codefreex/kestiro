// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xunit;

namespace Kestiro.Protect.Tests;

/// <summary>The shared cases of sdks/spec, which every library must answer in the same way.</summary>
public class VectorsTest
{
    private static string Read(string name) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "spec", name));

    private static JsonElement Spec(string name) => JsonDocument.Parse(Read(name)).RootElement;

    private static List<Input> Inputs(IEnumerable<JsonElement> list) => list.Select(i => new Input(i.Str("where"), i.Str("name"), i.Str("value"))).ToList();

    [Fact]
    public void TheBuiltInRulesAreTheSharedOnes() => Assert.Equal(Read("rules.json"), Protector.BuiltInRules());

    [Fact]
    public void Requests()
    {
        var r = new Rules(Read("rules.json"));
        List<JsonElement> cases = Spec("vectors.json").List("request").ToList();
        Assert.True(cases.Count > 100);
        Assert.Empty(cases.Select(c => (Case: c, Got: r.Scan(Inputs([c.GetProperty("input")])).Select(h => h.Rule).Distinct().Order(StringComparer.Ordinal)))
            .Where(x => !x.Got.SequenceEqual(x.Case.Strings("rules").Order(StringComparer.Ordinal))).Select(x => x.Case + " got " + string.Join(",", x.Got)));
    }

    [Fact]
    public void REQ_MON002_Calls()
    {
        var r = new Calls(new Rules(Read("rules.json")));
        List<JsonElement> cases = Spec("vectors.json").List("calls").ToList();
        Assert.True(cases.Count > 100);
        var bad = new List<string>();
        foreach (JsonElement c in cases)
        {
            JsonElement d = c.GetProperty("call");
            Hit? h = r.CheckAny(Inputs(c.List("inputs")), new Call(d.Str("kind"), d.Str("text"))
            {
                Args = d.Strings("args"), Dialect = d.Str("dialect"), Platform = d.Str("platform"), Format = d.Str("format"), Resolved = d.Strings("resolved"),
                AllowHosts = d.Strings("allow_hosts"),
            });
            if (c.Str("want") != (h?.Rule ?? "") || c.Yes("monitor_only") != (h?.MonitorOnly ?? false)) bad.Add($"{c} got {h}");
        }
        Assert.Empty(bad);
    }

    [Fact]
    public void SignedSettings()
    {
        JsonElement s = Spec("settings-vectors.json");
        byte[] key = Convert.FromBase64String(s.Str("public_key"));
        JsonElement signed = s.GetProperty("signed");
        Assert.Equal(5, Config.OpenConfig(signed, key).Version);
        Assert.Throws<CryptographicException>(() => Config.OpenConfig(s.GetProperty("changed"), key));
        Assert.Throws<CryptographicException>(() => Config.OpenRules(s.GetProperty("as_rules"), [key]));
        Assert.Throws<CryptographicException>(() => Config.OpenRules(signed, [key]));
        Assert.Throws<CryptographicException>(() => Config.OpenConfig(signed, RandomNumberGenerator.GetBytes(32)));
        Assert.True(Config.OpenRules(s.GetProperty("new_rules"), [key]).Version > new Rules(Read("rules.json")).Version);
    }

    // RFC 8032, section 7.1, tests 1 to 3.
    [Theory]
    [InlineData("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")]
    [InlineData("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")]
    [InlineData("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")]
    public void Signatures(string key, string message, string sig)
    {
        byte[] k = Convert.FromHexString(key), m = Convert.FromHexString(message), s = Convert.FromHexString(sig);
        Assert.True(Ed25519.Verify(k, m, s));
        Assert.False(Ed25519.Verify(k, [.. m, 0], s));
        s[40] ^= 1;
        Assert.False(Ed25519.Verify(k, m, s));
    }

    [Fact]
    public void REQ_MON003_ModesAndTemporaryRules()
    {
        JsonElement s = Spec("settings-vectors.json");
        var c = new Config(s.GetProperty("config").GetRawText());
        foreach (JsonElement m in s.List("modes"))
        {
            Assert.Equal((m.Str("want"), m.ToString()), (c.ModeFor(m.Str("method"), m.Str("path"), m.Str("call"), m.Str("rule"), m.Str("category")), m.ToString()));
        }
        var r = new Rules(Read("rules.json"));
        foreach (JsonElement t in s.List("temp"))
        {
            Assert.Equal(t.Strings("want"), c.MatchTemp(r, t.Str("method"), t.Str("path"), Inputs(t.List("inputs")), DateTimeOffset.UtcNow).Select(h => h.Rule));
        }
    }

    [Fact]
    public void OnlyNewerSignedSettingsAreTaken()
    {
        JsonElement s = Spec("settings-vectors.json");
        byte[] key = Convert.FromBase64String(s.Str("public_key"));
        var p = new Protector("http://127.0.0.1:1", s.Str("token"), "", "", [key]);
        long built = p.RulesVersion;
        Assert.Equal("monitor", p.Config.ModeFor("GET", "/", "", "x", "x"));
        p.Apply(JsonSerializer.SerializeToElement(new { config = s.GetProperty("signed"), rules = s.GetProperty("new_rules") }));
        Assert.Equal(5, p.Config.Version);
        Assert.True(p.RulesVersion > built);
        Assert.Throws<CryptographicException>(() => p.Apply(JsonSerializer.SerializeToElement(new { config = s.GetProperty("changed") })));
        Assert.Throws<ArgumentException>(() => new Protector("http://127.0.0.1:1", "kapp1.a.b", "", ""));
    }

    [Fact]
    public void Bodies()
    {
        static IReadOnlyList<Input> Of(string type, string body)
        {
            var rq = new WebRequestInfo("POST", "/x");
            rq.Header("Content-Type", type);
            byte[] b = Encoding.UTF8.GetBytes(body);
            rq.Header("Content-Length", b.Length.ToString(System.Globalization.CultureInfo.InvariantCulture));
            Assert.False(rq.Body(b.AsSpan(0, 1), 1000));
            Assert.True(rq.Body(b.AsSpan(1), 1000));
            return rq.BodyInputs();
        }
        Assert.Contains(new Input("json", "a.b", "x y"), Of("application/json", "{\"a\":{\"b\":[\"x y\"]},\"n\":1}"));
        Assert.Contains(new Input("form", "a", "'b"), Of("application/x-www-form-urlencoded", "a=%27b"));
        Assert.Contains(new Input("body", "", "{broken"), Of("application/json", "{broken"));
        IReadOnlyList<Input> many = Of("multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"../../x\"\r\n\r\nz\r\n--b\r\n"
            + "Content-Disposition: form-data; name=\"t\"\r\n\r\nhi there\r\n--b--\r\n");
        Assert.Contains(new Input("multipart_filename", "f", "../../x"), many);
        Assert.Contains(new Input("multipart", "t", "hi there"), many);
        var rq = new WebRequestInfo("GET", "/");
        rq.Header("Cookie", "sessionid=abc; theme=dark");
        Assert.Equal("session", rq.Credential!["kind"]);
        Assert.DoesNotContain("abc", JsonSerializer.Serialize(rq.Credential));
    }

    [Theory]
    [InlineData("-c \"echo a; id\"", "-c|echo a; id")]
    [InlineData("a\\\\b \"c \\\"d\\\" e\" f\\", "a\\\\b|c \"d\" e|f\\")]
    [InlineData("  x   \"\" y", "x||y")]
    public void ArgumentsAreTakenApartAsProgramsDo(string line, string want) => Assert.Equal(want.Split('|'), Hooks.Split(line));
}
