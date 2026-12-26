// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

// csFixtures are one unsafe and one safe ASP.NET Core controller per C# rule.
var csFixtures = []struct {
	slug     string
	sink     Sink
	pos, neg string
}{
	{"sql-injection", SQL, `using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

public class UsersController : Controller
{
    public IActionResult Find(string name)
    {
        using var conn = new SqlConnection("Server=.;Database=app;Integrated Security=true");
        var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + name + "'", conn);
        return Ok(cmd.ExecuteScalar());
    }
}
`, `using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

public class UsersController : Controller
{
    public IActionResult Find(string name)
    {
        using var conn = new SqlConnection("Server=.;Database=app;Integrated Security=true");
        var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = @name", conn);
        cmd.Parameters.AddWithValue("@name", name);
        return Ok(cmd.ExecuteScalar());
    }
}
`},
	{"command-injection", Command, `using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class PingController : Controller
{
    public IActionResult Ping(string host)
    {
        var p = Process.Start("/bin/sh", "-c \"ping -c 1 " + host + "\"");
        p.WaitForExit();
        return Ok();
    }
}
`, `using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class PingController : Controller
{
    public IActionResult Ping(string host)
    {
        var psi = new ProcessStartInfo("ping");
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("1");
        psi.ArgumentList.Add(host);
        Process.Start(psi)!.WaitForExit();
        return Ok();
    }
}
`},
	{"path-traversal", Path, `using System.IO;
using Microsoft.AspNetCore.Mvc;

public class FilesController : Controller
{
    public IActionResult Get(string name)
    {
        var path = Path.Combine("/srv/files", name);
        return PhysicalFile(path, "application/octet-stream");
    }
}
`, `using System.IO;
using Microsoft.AspNetCore.Mvc;

public class FilesController : Controller
{
    public IActionResult Get(string name)
    {
        var path = Path.Combine("/srv/files", Path.GetFileName(name));
        return PhysicalFile(path, "application/octet-stream");
    }
}
`},
	{"reflected-xss", XSS, `using Microsoft.AspNetCore.Mvc;

public class HelloController : Controller
{
    public IActionResult Greet(string name)
    {
        return Content("<p>Hello " + name + "</p>", "text/html");
    }
}
`, `using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Mvc;

public class HelloController : Controller
{
    public IActionResult Greet(string name)
    {
        return Content("<p>Hello " + HtmlEncoder.Default.Encode(name) + "</p>", "text/html");
    }
}
`},
	{"open-redirect", Redirect, `using Microsoft.AspNetCore.Mvc;

public class AccountController : Controller
{
    public IActionResult Done(string returnUrl)
    {
        return Redirect(returnUrl);
    }
}
`, `using Microsoft.AspNetCore.Mvc;

public class AccountController : Controller
{
    public IActionResult Done(string returnUrl)
    {
        if (Url.IsLocalUrl(returnUrl))
            return Redirect(returnUrl);
        return RedirectToAction("Index", "Home");
    }
}
`},
	{"ssrf", SSRF, `using Microsoft.AspNetCore.Mvc;

public class PreviewController : Controller
{
    private readonly HttpClient _http;
    public PreviewController(HttpClient http) => _http = http;

    public async Task<IActionResult> Fetch(string url)
    {
        var html = await _http.GetStringAsync(url);
        return Ok(html.Length);
    }
}
`, `using Microsoft.AspNetCore.Mvc;

public class PreviewController : Controller
{
    private readonly HttpClient _http;
    public PreviewController(HttpClient http) => _http = http;

    public async Task<IActionResult> Fetch(string id)
    {
        var html = await _http.GetStringAsync($"https://api.example.com/items/{Uri.EscapeDataString(id)}");
        return Ok(html.Length);
    }
}
`},
	{"unsafe-deserialization", Deserialize, `using System.Runtime.Serialization.Formatters.Binary;
using Microsoft.AspNetCore.Mvc;

public class ImportController : Controller
{
    [HttpPost]
    public IActionResult Upload()
    {
        var formatter = new BinaryFormatter();
        var data = formatter.Deserialize(Request.Body);
        return Ok(data != null);
    }
}
`, `using System.Text.Json;
using Microsoft.AspNetCore.Mvc;

public class ImportController : Controller
{
    [HttpPost]
    public async Task<IActionResult> Upload()
    {
        var data = await JsonSerializer.DeserializeAsync<Order>(Request.Body);
        return Ok(data != null);
    }
}
`},
	{"xml-external-entities", XXE, `using System.Xml;
using Microsoft.AspNetCore.Mvc;

public class FeedController : Controller
{
    [HttpPost]
    public IActionResult Parse([FromForm] string xml)
    {
        var doc = new XmlDocument();
        doc.XmlResolver = new XmlUrlResolver();
        doc.LoadXml(xml);
        return Ok(doc.DocumentElement?.Name);
    }
}
`, `using System.Xml;
using Microsoft.AspNetCore.Mvc;

public class FeedController : Controller
{
    [HttpPost]
    public IActionResult Parse([FromForm] string xml)
    {
        var doc = new XmlDocument();
        doc.XmlResolver = null;
        doc.LoadXml(xml);
        return Ok(doc.DocumentElement?.Name);
    }
}
`},
	{"ldap-injection", LDAP, `using System.DirectoryServices;
using Microsoft.AspNetCore.Mvc;

public class DirectoryController : Controller
{
    public IActionResult Lookup(string user)
    {
        var searcher = new DirectorySearcher("(&(objectClass=user)(sAMAccountName=" + user + "))");
        return Ok(searcher.FindOne() != null);
    }
}
`, `using System.DirectoryServices;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

public class DirectoryController : Controller
{
    public IActionResult Lookup(string user)
    {
        if (!Regex.IsMatch(user, "^[a-zA-Z0-9]+$"))
            return BadRequest();
        var searcher = new DirectorySearcher("(&(objectClass=user)(sAMAccountName=" + user + "))");
        return Ok(searcher.FindOne() != null);
    }
}
`},
	{"xpath-injection", XPath, `using System.Xml;
using Microsoft.AspNetCore.Mvc;

public class CatalogController : Controller
{
    public IActionResult Find(string name)
    {
        var doc = new XmlDocument();
        doc.Load("catalog.xml");
        var node = doc.SelectSingleNode("//product[@name='" + name + "']");
        return Ok(node?.InnerText);
    }
}
`, `using System.Xml;
using Microsoft.AspNetCore.Mvc;

public class CatalogController : Controller
{
    public IActionResult Find(int id)
    {
        var doc = new XmlDocument();
        doc.Load("catalog.xml");
        var node = doc.SelectSingleNode("//product[@id='" + id + "']");
        return Ok(node?.InnerText);
    }
}
`},
	{"code-injection", Code, `using Microsoft.AspNetCore.Mvc;
using Microsoft.CodeAnalysis.CSharp.Scripting;

public class CalcController : Controller
{
    public async Task<IActionResult> Eval(string expr)
    {
        var result = await CSharpScript.EvaluateAsync<double>(expr);
        return Ok(result);
    }
}
`, `using Microsoft.AspNetCore.Mvc;
using Microsoft.CodeAnalysis.CSharp.Scripting;

public class CalcController : Controller
{
    public async Task<IActionResult> Eval(string expr)
    {
        if (!double.TryParse(expr, out var x))
            return BadRequest();
        var result = await CSharpScript.EvaluateAsync<double>($"Math.Sqrt({x})");
        return Ok(result);
    }
}
`},
	{"weak-hash", WeakHash, `using System.Security.Cryptography;
using Microsoft.AspNetCore.Mvc;

public class ChecksumController : Controller
{
    public IActionResult Sum(string text)
    {
        using var md5 = MD5.Create();
        return Ok(Convert.ToHexString(md5.ComputeHash(System.Text.Encoding.UTF8.GetBytes(text))));
    }
}
`, `using System.Security.Cryptography;
using Microsoft.AspNetCore.Mvc;

public class ChecksumController : Controller
{
    public IActionResult Sum(string text)
    {
        using var sha = SHA256.Create();
        return Ok(Convert.ToHexString(sha.ComputeHash(System.Text.Encoding.UTF8.GetBytes(text))));
    }
}
`},
	{"weak-crypto", WeakCipher, `using System.Security.Cryptography;
using Microsoft.AspNetCore.Mvc;

public class VaultController : Controller
{
    public IActionResult Seal(string text)
    {
        using var des = DES.Create();
        var enc = des.CreateEncryptor();
        return Ok(enc.OutputBlockSize);
    }
}
`, `using System.Security.Cryptography;
using Microsoft.AspNetCore.Mvc;

public class VaultController : Controller
{
    public IActionResult Seal(string text)
    {
        using var aes = Aes.Create();
        var enc = aes.CreateEncryptor();
        return Ok(enc.OutputBlockSize);
    }
}
`},
	{"predictable-random", WeakRandom, `using Microsoft.AspNetCore.Mvc;

public class TokenController : Controller
{
    public IActionResult Issue()
    {
        var token = new Random().Next(100000, 999999).ToString();
        return Ok(token);
    }
}
`, `using System.Security.Cryptography;
using Microsoft.AspNetCore.Mvc;

public class TokenController : Controller
{
    public IActionResult Issue()
    {
        var token = RandomNumberGenerator.GetInt32(100000, 999999).ToString();
        return Ok(token);
    }
}
`},
}

func init() {
	fs := make([]RuleFixture, 0, len(csFixtures))
	for _, f := range csFixtures {
		fs = append(fs, RuleFixture{Slug: f.slug, Sink: f.sink, Pos: f.pos, Neg: f.neg})
	}
	addFixtures("csharp", fs)
}
