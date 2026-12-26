// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"strings"
	"testing"
)

// csController wraps an action body in a controller with the usings and
// fields the cases need.
func csCtrl(params, body string) string {
	return `using System;
using System.IO;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

namespace Shop.Controllers;

[ApiController]
[Route("api/[controller]")]
public class ItemsController : ControllerBase
{
    private readonly HttpClient _http = new HttpClient();
    private static readonly string[] Allowed = { "name", "price" };

    [HttpGet("{id}")]
    public async Task<IActionResult> Get(` + params + `)
    {
` + body + `
        return Ok();
    }
}
`
}

const csSQL = "        var cmd = new SqlCommand(\"SELECT * FROM Items WHERE Name = '\" + v + \"'\", conn);\n"

func TestCSharpSources(t *testing.T) {
	for _, tc := range []struct {
		name, params, body string
		want               Sink
	}{
		{"action parameter", "string v", csSQL, SQL},
		{"number parameter", "int v", csSQL, 0},
		{"guid parameter", "Guid v", csSQL, 0},
		{"from query", "[FromQuery(Name = \"q\")] string v", csSQL, SQL},
		{"from services", "[FromServices] IItemStore v", csSQL, 0},
		{"service interface", "IItemStore v", csSQL, 0},
		{"cancellation token", "CancellationToken v", csSQL, 0},
		{"body object field", "[FromBody] ItemQuery q", "        var v = q.Name;\n" + csSQL, SQL},
		{"query collection", "", "        string v = Request.Query[\"name\"];\n" + csSQL, SQL},
		{"query to string", "", "        var v = Request.Query[\"name\"].ToString();\n" + csSQL, SQL},
		{"request method", "", "        var v = Request.Method;\n" + csSQL, 0},
		{"form", "", "        var v = Request.Form[\"name\"];\n" + csSQL, SQL},
		{"cookie", "", "        var v = Request.Cookies[\"name\"];\n" + csSQL, SQL},
		{"header", "", "        var v = Request.Headers[\"X-Name\"];\n" + csSQL, SQL},
		{"route values", "", "        var v = (string)Request.RouteValues[\"id\"];\n" + csSQL, SQL},
		{"path", "", "        var v = Request.Path.Value;\n" + csSQL, SQL},
		{"context request", "", "        var v = HttpContext.Request.Query[\"name\"];\n" + csSQL, SQL},
		{"body reader", "", "        using var reader = new StreamReader(Request.Body);\n        var v = await reader.ReadToEndAsync();\n" + csSQL, SQL},
		{"read form", "", "        var form = await Request.ReadFormAsync();\n        var v = form[\"name\"];\n" + csSQL, SQL},
		{"try get value", "", "        Request.Query.TryGetValue(\"name\", out var v);\n" + csSQL, SQL},
		{"try parse", "string s", "        int.TryParse(s, out var v);\n" + csSQL, 0},
		{"parse", "string s", "        var v = int.Parse(s);\n" + csSQL, 0},
		{"convert", "string s", "        var v = Convert.ToInt32(s);\n" + csSQL, 0},
		{"allowlist", "string v", "        if (!Allowed.Contains(v)) return BadRequest();\n" + csSQL, 0},
		{"allowlist set", "string v", "        var ok = new HashSet<string> { \"a\", \"b\" };\n        if (!ok.Contains(v)) return BadRequest();\n" + csSQL, 0},
		{"tight pattern", "string v", "        if (!Regex.IsMatch(v, \"^[a-zA-Z0-9]+$\")) return BadRequest();\n" + csSQL, 0},
		{"loose pattern", "string v", "        if (!Regex.IsMatch(v, \".+\")) return BadRequest();\n" + csSQL, SQL},
		{"coalesce", "string s", "        var v = s ?? \"all\";\n" + csSQL, SQL},
		{"coalesce constant", "string s", "        string v = null;\n        v ??= \"all\";\n" + csSQL, 0},
		{"interpolated", "string s", "        var v = $\"%{s}%\";\n" + csSQL, SQL},
		{"switch expression", "string s", "        var v = s switch { \"a\" => \"alpha\", \"b\" => \"beta\", _ => \"other\" };\n" + csSQL, 0},
		{"switch expression passes", "string s", "        var v = s switch { \"a\" => \"alpha\", _ => s };\n" + csSQL, SQL},
		{"ternary", "string s", "        const bool strict = true;\n        var v = strict ? \"x\" : s;\n" + csSQL, 0},
		{"builder", "string s", "        var sb = new StringBuilder(\"%\");\n        sb.Append(s).AppendLine();\n        var v = sb.ToString();\n" + csSQL, SQL},
		{"list", "string s", "        var xs = new List<string>();\n        xs.Add(\"a\");\n        xs.Add(s);\n        var v = xs[0];\n" + csSQL, 0},
		{"list item", "string s", "        var xs = new List<string> { \"a\", s };\n        var v = xs[1];\n" + csSQL, SQL},
		{"dictionary", "string s", "        var d = new Dictionary<string, string> { [\"k\"] = s, [\"j\"] = \"x\" };\n        var v = d[\"j\"];\n" + csSQL, 0},
		{"dictionary taint", "string s", "        var d = new Dictionary<string, string>();\n        d.Add(\"k\", s);\n        var v = d[\"k\"];\n" + csSQL, SQL},
		{"linq query", "string s", "        var names = new[] { s, \"b\" };\n        var q = from n in names where n.Length > 1 select n.Trim();\n        var v = q.First();\n" + csSQL, SQL},
		{"linq method", "string s", "        var v = new[] { s }.Select(x => x.ToUpper()).FirstOrDefault();\n" + csSQL, SQL},
		{"local function", "string s", "        string Wrap(string x) => \"%\" + x;\n        var v = Wrap(s);\n" + csSQL, SQL},
		{"lambda variable", "string s", "        Func<string, string> wrap = x => \"%\" + x;\n        var v = wrap(s);\n" + csSQL, SQL},
		{"deconstruction", "string s", "        var (v, n) = (s, 1);\n" + csSQL, SQL},
		{"deconstruction other", "string s", "        var (n, v) = (s, \"x\");\n" + csSQL, 0},
		{"pattern is", "object o", "        if (o is string v) {\n" + csSQL + "        }\n", SQL},
		{"anonymous object", "string s", "        var a = new { Name = s, Kind = \"x\" };\n        var v = a.Kind;\n" + csSQL, 0},
		{"anonymous object taint", "string s", "        var a = new { Name = s };\n        var v = a.Name;\n" + csSQL, SQL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := run("Controllers/ItemsController.cs", csCtrl(tc.params, tc.body))
			if sinks(got) != tc.want {
				t.Fatalf("sinks %b, want %b: %v", sinks(got), tc.want, got)
			}
		})
	}
}

func TestCSharpSinks(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"sql text", "        cmd.CommandText = \"DELETE FROM Items WHERE Id = \" + v;\n", SQL},
		{"sql parameters", "        var c2 = new SqlCommand(\"DELETE FROM Items WHERE Id = @id\", conn);\n        c2.Parameters.AddWithValue(\"@id\", v);\n", 0},
		{"sql initializer", "        var c2 = new SqlCommand { CommandText = \"SELECT \" + v, Connection = conn };\n", SQL},
		{"ef raw", "        var rows = _db.Items.FromSqlRaw(\"SELECT * FROM Items WHERE Name = '\" + v + \"'\").ToList();\n", SQL},
		{"ef interpolated", "        var rows = _db.Items.FromSqlInterpolated($\"SELECT * FROM Items WHERE Name = {v}\").ToList();\n", 0},
		{"ef execute raw", "        _db.Database.ExecuteSqlRaw($\"DELETE FROM Items WHERE Name = '{v}'\");\n", SQL},
		{"ef from sql formattable", "        var rows = _db.Items.FromSql($\"SELECT * FROM Items WHERE Name = {v}\");\n", 0},
		{"ef from sql string", "        var q = $\"SELECT * FROM Items WHERE Name = '{v}'\";\n        var rows = _db.Items.FromSql(q);\n", SQL},
		{"dapper", "        using var conn = new SqlConnection(\"x\");\n        var rows = conn.Query<Item>(\"SELECT * FROM Items WHERE Name = '\" + v + \"'\");\n", SQL},
		{"dapper parameters", "        using var conn = new SqlConnection(\"x\");\n        var rows = conn.Query<Item>(\"SELECT * FROM Items WHERE Name = @v\", new { v });\n", 0},
		{"adapter", "        var da = new SqlDataAdapter(\"SELECT * FROM Items WHERE Name = '\" + v + \"'\", conn);\n", SQL},
		{"process", "        Process.Start(\"ping\", \"-c 1 \" + v);\n", Command},
		{"process start info", "        var psi = new ProcessStartInfo { FileName = \"git\", Arguments = \"log \" + v };\n        Process.Start(psi);\n", Command},
		{"process argument list", "        var psi = new ProcessStartInfo(\"git\");\n        psi.ArgumentList.Add(v);\n        Process.Start(psi);\n", 0},
		{"process file name", "        var psi = new ProcessStartInfo();\n        psi.FileName = v;\n        Process.Start(psi);\n", Command},
		{"file read", "        var text = System.IO.File.ReadAllText(Path.Combine(\"/data\", v));\n", Path},
		{"file name only", "        var text = System.IO.File.ReadAllText(Path.Combine(\"/data\", Path.GetFileName(v)));\n", 0},
		{"full path checked", "        var full = Path.GetFullPath(Path.Combine(\"/data\", v));\n        if (!full.StartsWith(\"/data/\")) return BadRequest();\n        var text = System.IO.File.ReadAllText(full);\n", 0},
		{"full path unchecked", "        var full = Path.GetFullPath(Path.Combine(\"/data\", v));\n        var text = System.IO.File.ReadAllText(full);\n", Path},
		{"file stream", "        using var fs = new FileStream(\"/data/\" + v, FileMode.Open);\n", Path},
		{"stream reader over body", "        using var sr = new StreamReader(Request.Body);\n", 0},
		{"directory", "        var files = Directory.GetFiles(\"/data/\" + v);\n", Path},
		{"file info", "        var fi = new FileInfo(\"/data/\" + v);\n        fi.Delete();\n", Path},
		{"physical file", "        return PhysicalFile(\"/data/\" + v, \"text/plain\");\n", Path},
		{"file result string", "        return File(\"/data/\" + v, \"text/plain\");\n", Path},
		{"file result bytes", "        var bytes = Convert.FromBase64String(v);\n        return File(bytes, \"image/png\");\n", 0},
		{"http client", "        var body = await _http.GetStringAsync(v);\n", SSRF},
		{"http client fixed host", "        var body = await _http.GetStringAsync($\"https://api.example.com/items/{v}\");\n", 0},
		{"http request message", "        var res = await _http.SendAsync(new HttpRequestMessage(HttpMethod.Get, v));\n", SSRF},
		{"uri", "        var res = await _http.GetAsync(new Uri(v));\n", SSRF},
		{"web client", "        var wc = new WebClient();\n        var s = wc.DownloadString(v);\n", SSRF},
		{"web request", "        var req = WebRequest.Create(v);\n", SSRF},
		{"rest client", "        var rc = new RestClient(v);\n", SSRF},
		{"redirect", "        return Redirect(v);\n", Redirect},
		{"local redirect", "        return LocalRedirect(v);\n", 0},
		{"redirect checked", "        if (Url.IsLocalUrl(v)) { return Redirect(v); }\n", 0},
		{"redirect checked negated", "        if (!Url.IsLocalUrl(v)) return BadRequest();\n        return Redirect(v);\n", 0},
		{"redirect result", "        return new RedirectResult(v);\n", Redirect},
		{"response redirect", "        Response.Redirect(v);\n", Redirect},
		{"location header", "        Response.Headers[\"Location\"] = v;\n", Redirect},
		{"content html", "        return Content(\"<p>\" + v + \"</p>\", \"text/html\");\n", XSS},
		{"content plain", "        return Content(\"<p>\" + v + \"</p>\");\n", 0},
		{"content encoded", "        return Content(\"<p>\" + HtmlEncoder.Default.Encode(v) + \"</p>\", \"text/html\");\n", 0},
		{"content web utility", "        return Content(\"<p>\" + WebUtility.HtmlEncode(v) + \"</p>\", \"text/html\");\n", 0},
		{"content result", "        return new ContentResult { Content = \"<b>\" + v, ContentType = \"text/html\" };\n", XSS},
		{"content result json", "        return new ContentResult { Content = v, ContentType = \"application/json\" };\n", 0},
		{"html string", "        var h = new HtmlString(v);\n", XSS},
		{"write html", "        Response.ContentType = \"text/html\";\n        await Response.WriteAsync(\"<p>\" + v);\n", XSS},
		{"write plain", "        await Response.WriteAsync(\"<p>\" + v);\n", 0},
		{"ldap", "        var ds = new DirectorySearcher(\"(uid=\" + v + \")\");\n", LDAP},
		{"ldap filter", "        var ds = new DirectorySearcher(entry);\n        ds.Filter = \"(uid=\" + v + \")\";\n", LDAP},
		{"xpath", "        var nodes = doc.SelectNodes(\"//item[@name='\" + v + \"']\");\n", XPath},
		{"binary formatter", "        var bf = new BinaryFormatter();\n        var o = bf.Deserialize(new MemoryStream(Convert.FromBase64String(v)));\n", Deserialize},
		{"json type names", "        var o = JsonConvert.DeserializeObject(v, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All });\n", Deserialize},
		{"json no type names", "        var o = JsonConvert.DeserializeObject<Item>(v, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None });\n", 0},
		{"system text json", "        var o = JsonSerializer.Deserialize<Item>(v);\n", 0},
		{"xxe", "        var xd = new XmlDocument();\n        xd.XmlResolver = new XmlUrlResolver();\n        xd.LoadXml(v);\n", XXE},
		{"xxe off", "        var xd = new XmlDocument { XmlResolver = null };\n        xd.LoadXml(v);\n", 0},
		{"xml reader dtd", "        var rs = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };\n        using var xr = XmlReader.Create(new StringReader(v), rs);\n", XXE},
		{"xml reader default", "        var rs = new XmlReaderSettings();\n        using var xr = XmlReader.Create(new StringReader(v), rs);\n", 0},
		{"script", "        var r = await CSharpScript.EvaluateAsync<int>(v);\n", Code},
		{"script number", "        int.TryParse(v, out var n);\n        var r = await CSharpScript.EvaluateAsync<int>($\"{n} * 2\");\n", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := run("Controllers/ItemsController.cs", csCtrl("string v", tc.body))
			if sinks(got) != tc.want {
				t.Fatalf("sinks %b, want %b: %v", sinks(got), tc.want, got)
			}
		})
	}
}

func TestCSharpWeak(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"md5", "        using var h = MD5.Create();\n", WeakHash},
		{"md5 provider", "        var h = new MD5CryptoServiceProvider();\n", WeakHash},
		{"sha1 data", "        var d = SHA1.HashData(new byte[] { 1 });\n", WeakHash},
		{"sha256", "        using var h = SHA256.Create();\n", 0},
		{"des", "        using var c = DES.Create();\n", WeakCipher},
		{"triple des", "        var c = new TripleDESCryptoServiceProvider();\n", WeakCipher},
		{"aes ecb", "        using var c = Aes.Create();\n        c.Mode = CipherMode.ECB;\n", WeakCipher},
		{"aes", "        using var c = Aes.Create();\n", 0},
		{"random", "        var r = new Random();\n", WeakRandom},
		{"secure random", "        var b = RandomNumberGenerator.GetBytes(32);\n", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := run("Controllers/ItemsController.cs", csCtrl("", tc.body))
			if sinks(got) != tc.want {
				t.Fatalf("sinks %b, want %b: %v", sinks(got), tc.want, got)
			}
		})
	}
}

// Classic ASP.NET: the request is a property of the page or controller.
func TestCSharpClassic(t *testing.T) {
	page := `using System;
using System.Web;
using System.Web.UI;

public partial class Search : Page
{
    protected void Page_Load(object sender, EventArgs e)
    {
        string q = %s;
        Response.Write("<p>" + q + "</p>");
    }
}
`
	for _, tc := range []struct {
		src  string
		want Sink
	}{
		{"Request.QueryString[\"q\"]", XSS},
		{"Request[\"q\"]", XSS},
		{"Request.Params[\"q\"]", XSS},
		{"Request.Form[\"q\"]", XSS},
		{"Request.Cookies[\"q\"].Value", XSS},
		{"Request.RawUrl", XSS},
		{"HttpUtility.HtmlEncode(Request.QueryString[\"q\"])", 0},
		{"Server.HtmlEncode(Request.QueryString[\"q\"])", 0},
		{"\"fixed\"", 0},
	} {
		got := run("Search.aspx.cs", strings.Replace(page, "%s", tc.src, 1))
		if sinks(got) != tc.want {
			t.Errorf("%s: sinks %b, want %b: %v", tc.src, sinks(got), tc.want, got)
		}
	}
	handler := `public class Download : IHttpHandler
{
    public void ProcessRequest(HttpContext context)
    {
        var name = context.Request.QueryString["f"];
        context.Response.TransmitFile(%s);
        var text = System.IO.File.ReadAllText(%s);
    }
    public bool IsReusable => false;
}
`
	got := run("Download.ashx.cs", strings.ReplaceAll(handler, "%s", "\"C:\\\\files\\\\\" + name"))
	if sinks(got) != Path {
		t.Fatalf("handler request not followed: %v", got)
	}
	got = run("Download.ashx.cs", strings.ReplaceAll(handler, "%s", "\"C:\\\\files\\\\\" + Path.GetFileName(name)"))
	if sinks(got) != 0 {
		t.Fatalf("base name reported: %v", got)
	}
}

func TestCSharpAcrossFiles(t *testing.T) {
	ctrl := `using Microsoft.AspNetCore.Mvc;
using Shop.Data;

namespace Shop.Controllers
{
    [ApiController]
    [Route("api/users")]
    public class UsersController : ControllerBase
    {
        private readonly IUserRepository repo;

        public UsersController(IUserRepository repo)
        {
            this.repo = repo;
        }

        [HttpGet("{id}")]
        public ActionResult<User> Get(%s id)
        {
            var user = repo.Find(id.ToString());
            return user is null ? NotFound() : Ok(user);
        }
    }
}
`
	iface := `namespace Shop.Data;

public interface IUserRepository
{
    User? Find(string id);
}
`
	impl := `using Microsoft.Data.SqlClient;

namespace Shop.Data;

public sealed class UserRepository : IUserRepository
{
    private readonly string _cs;
    public UserRepository(IConfiguration config) => _cs = config.GetConnectionString("Main");

    public User? Find(string id)
    {
        using var conn = new SqlConnection(_cs);
        conn.Open();
        using var cmd = new SqlCommand("SELECT Id, Name FROM Users WHERE Id = '" + id + "'", conn);
        using var reader = cmd.ExecuteReader();
        return reader.Read() ? new User(reader.GetString(0), reader.GetString(1)) : null;
    }
}

public record User(string Id, string Name);
`
	got := run("Controllers/UsersController.cs", strings.Replace(ctrl, "%s", "string", 1), "Data/IUserRepository.cs", iface, "Data/UserRepository.cs", impl)
	if sinks(got) != SQL {
		t.Fatalf("repository call not followed: %v", got)
	}
	for _, f := range got {
		if f.File != "Data/UserRepository.cs" || f.SourceFile != "Controllers/UsersController.cs" || !strings.Contains(f.Source, "id") {
			t.Fatalf("finding: %+v", f)
		}
	}
	got = run("Controllers/UsersController.cs", strings.Replace(ctrl, "%s", "int", 1), "Data/IUserRepository.cs", iface, "Data/UserRepository.cs", impl)
	if sinks(got) != 0 {
		t.Fatalf("number id reported: %v", got)
	}
}

func TestCSharpMinimalAPI(t *testing.T) {
	program := `using Shop;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddScoped<IClock, Clock>();
var app = builder.Build();

app.MapGet("/search", (string q, IClock clock) => Db.Search(q));
app.MapGet("/count/{n:int}", (int n) => Db.Search(n.ToString()));
app.MapPost("/files", async (HttpRequest req) =>
{
    var name = req.Query["name"];
    return Results.Text(await File.ReadAllTextAsync(Store.PathFor(name)));
});
app.MapGet("/go", (string to) => Results.Redirect(to));
app.MapGet("/home", ([FromServices] IClock clock, string to) => Results.LocalRedirect(to));
app.MapGet("/byname", GetByName);

app.Run();

static IResult GetByName(string name) => Results.Ok(Db.Search(name));
`
	db := `using Dapper;
using Microsoft.Data.Sqlite;

namespace Shop;

public static class Db
{
    public static IEnumerable<string> Search(string term)
    {
        using var conn = new SqliteConnection("Data Source=shop.db");
        return conn.Query<string>($"SELECT name FROM items WHERE name LIKE '%{term}%'");
    }
}

public static class Store
{
    public static string PathFor(string name) => Path.Combine("/srv/store", name);
}
`
	got := run("Program.cs", program, "Data/Db.cs", db)
	for _, f := range got {
		if f.File == "Data/Db.cs" && f.SourceFile != "Program.cs" {
			t.Fatalf("source not in Program.cs: %+v", f)
		}
	}
	if sinks(got) != SQL|Path|Redirect {
		t.Fatalf("sinks %b: %v", sinks(got), got)
	}
	for _, f := range got {
		if f.Sink == Redirect && f.Line != 14 {
			t.Fatalf("redirect at line %d: %v", f.Line, got)
		}
	}
	for _, f := range got {
		if f.Sink == SQL && f.SourceLine != 7 {
			t.Fatalf("query source at line %d: %v", f.SourceLine, got)
		}
	}
}

func TestCSharpRazorPage(t *testing.T) {
	page := `using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Shop.Pages;

public class ReportModel : PageModel
{
    private readonly ShopContext _db;
    public ReportModel(ShopContext db) => _db = db;

    [BindProperty(SupportsGet = true)]
    public string? Filter { get; set; }

    [BindProperty]
    public int Page { get; set; }

    public string Title { get; set; } = "Report";

    public IList<Item> Items { get; private set; } = new List<Item>();

    public void OnGet()
    {
        Items = _db.Items.FromSqlRaw(%s).ToList();
    }

    public IActionResult OnPostExport(string format)
    {
        return Content("<h1>" + format + "</h1>", "text/html");
    }
}
`
	for _, tc := range []struct {
		q    string
		want Sink
	}{
		{"\"SELECT * FROM Items WHERE Name LIKE '%\" + Filter + \"%'\"", SQL | XSS},
		{"\"SELECT * FROM Items WHERE Name LIKE '%\" + this.Filter + \"%'\"", SQL | XSS},
		{"\"SELECT * FROM Items LIMIT \" + Page", XSS},
		{"\"SELECT * FROM Items WHERE Title = '\" + Title + \"'\"", XSS},
	} {
		got := run("Pages/Report.cshtml.cs", strings.Replace(page, "%s", tc.q, 1))
		if sinks(got) != tc.want {
			t.Errorf("%s: sinks %b, want %b: %v", tc.q, sinks(got), tc.want, got)
		}
	}
}

// A long file with records, pattern matching, LINQ, async code,
// attributes, preprocessor lines and raw strings still has its flow found
// at the end.
func TestCSharpMessyFile(t *testing.T) {
	src := `// <auto-generated-like header>
#nullable enable
#pragma warning disable CS1591
global using System.Linq;
using static System.Math;
using Json = System.Text.Json.JsonSerializer;

namespace Shop.Api.Controllers;

#region Models
public sealed record Money(decimal Amount, string Currency)
{
    public static Money Zero => new(0m, "EUR");
    public Money Add(Money other) => this with { Amount = Amount + other.Amount };
}

public record struct Point(int X, int Y);

public enum Status : byte { Draft = 1, Live = 2, Gone = 3 }

[Flags]
public enum Rights { None = 0, Read = 1 << 0, Write = 1 << 1 }

public interface IShape { double Area(); }
public abstract class ShapeBase<T> : IShape where T : struct
{
    protected T Size { get; init; }
    public abstract double Area();
    public override string ToString() => $"{GetType().Name}({Size})";
}
public class Circle : ShapeBase<double>
{
    public Circle(double r) { Size = r; }
    public override double Area() => PI * Size * Size;
}
#endregion

/// <summary>Orders.</summary>
[ApiController]
[Route("api/v{version:apiVersion}/[controller]")]
[Produces("application/json")]
public partial class OrdersController(ILogger<OrdersController> logger, ShopContext db) : ControllerBase
{
    private const string Table = "orders";
    private static readonly IReadOnlyDictionary<Status, string> Labels = new Dictionary<Status, string>
    {
        [Status.Draft] = "draft",
        [Status.Live] = "live",
    };
    private readonly object _gate = new();
    private int _count;

    public string Describe(object? o) => o switch
    {
        null => "nothing",
        int n when n > 10 => $"big {n}",
        int n => $"small {n}",
        string { Length: > 3 } s => s[..3],
        Point(var x, var y) => $"{x},{y}",
        Money { Currency: "EUR" } m => m.Amount.ToString("0.00"),
        IShape shape and not Circle => shape.Area().ToString(),
        _ => "other",
    };

    [HttpGet("stats")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<IActionResult> Stats([FromQuery] int days = 7, CancellationToken ct = default)
    {
        var since = DateTime.UtcNow.AddDays(-Abs(days));
        var totals = await db.Orders
            .Where(o => o.Created >= since && o.Status != Status.Gone)
            .GroupBy(o => o.Status)
            .Select(g => new { Status = g.Key, Count = g.Count() })
            .ToListAsync(ct);
        var byLabel = (from t in totals
                       let label = Labels.TryGetValue(t.Status, out var l) ? l : "unknown"
                       orderby t.Count descending
                       select new { label, t.Count }).ToArray();
        lock (_gate) { _count++; }
        checked { _count += 1; }
        logger.LogInformation("Stats for {Days} days", days);
        return Ok(byLabel);
    }

    private static IEnumerable<int> Evens(int max)
    {
        for (var i = 0; i < max; i++)
        {
            if (i % 2 != 0) continue;
            yield return i;
        }
    }

    [HttpPost("{id:guid}/notes")]
    public async Task<IActionResult> AddNote(Guid id, [FromBody] NoteDto dto)
    {
        var (title, body) = dto;
        var note = dto with { Title = title.Trim() };
        var json = Json.Serialize(note);
        var sql = $$"""
            INSERT INTO {{Table}} (id, note)
            VALUES ('{{id}}', '{{json}}')
            """;
        await db.Database.ExecuteSqlRawAsync(sql, id);
        return NoContent();
    }

#if DEBUG
    [HttpGet("debug")]
    public IActionResult Debug() => Ok(Evens(10).ToList());
#endif

    [HttpGet("search")]
    public async Task<IActionResult> Search(string? term, [FromHeader(Name = "X-Sort")] string? sort)
    {
        term ??= string.Empty;
        var column = sort?.ToLowerInvariant() switch
        {
            "date" => "created",
            "total" => "total",
            _ => "id",
        };
        var raw = @"SELECT * FROM orders
                    WHERE note LIKE '%" + term + @"%'
                    ORDER BY " + column;
        var rows = await db.Orders.FromSqlRaw(raw).AsNoTracking().ToListAsync();
        return Ok(rows);
    }
}

public record NoteDto(string Title, string Body);
`
	got := run("Controllers/OrdersController.cs", src)
	lines := map[int]Sink{}
	for _, f := range got {
		lines[f.Line] |= f.Sink
	}
	end := strings.Count(src[:strings.Index(src, "FromSqlRaw(raw)")], "\n") + 1
	note := strings.Count(src[:strings.Index(src, "ExecuteSqlRawAsync(sql")], "\n") + 1
	if lines[end] != SQL || lines[note] != SQL || len(got) != 2 {
		t.Fatalf("want the two queries (lines %d, %d), got %v", note, end, got)
	}
}

// The parser must not stop on code it does not model.
func TestCSharpParserSurvives(t *testing.T) {
	src := `namespace N { using System; unsafe struct S { fixed byte buf[16]; public int* P; }
class C<T> where T : class, new() {
  public event EventHandler? Changed;
  public T this[int i] { get => default!; set { } }
  public static C<T> operator +(C<T> a, C<T> b) => a;
  public static implicit operator string(C<T> c) => "";
  ~C() { }
  delegate void D(int x);
  int[,] grid = new int[3, 3];
  void M(ref int a, out int b, in int c, params object[] rest) { b = a + c; goto done; done: ; }
  async IAsyncEnumerable<int> N() { await foreach (var x in Src()) yield return x; }
  object O() => (a: 1, b: "x");
  void P() { var s = stackalloc int[4]; var r = 1..^1; Span<int> sp = s[r]; }
  string Q(string? x) => x!.Trim()?.ToString() ?? throw new ArgumentNullException(nameof(x));
}
}
` + csCtrl("string v", csSQL)
	got := run("Controllers/ItemsController.cs", src)
	if sinks(got) != SQL {
		t.Fatalf("flow after unusual code not found: %v", got)
	}
}

func TestCSharpExtensionMethod(t *testing.T) {
	ext := `namespace Shop;
public static class Sql
{
    public static string Quote(this string s) => "'" + s + "'";
    public static string Safe(this string s) => s.Replace("'", "''");
}
`
	for _, tc := range []struct {
		call string
		want Sink
	}{
		{"v.Quote()", SQL},
		{"\"'\" + v.Safe() + \"'\"", 0},
	} {
		body := "        var cmd = new SqlCommand(\"SELECT * FROM Items WHERE Name = \" + " + tc.call + ", conn);\n"
		got := run("Controllers/ItemsController.cs", csCtrl("string v", body), "Sql.cs", ext)
		if sinks(got) != tc.want {
			t.Errorf("%s: sinks %b, want %b: %v", tc.call, sinks(got), tc.want, got)
		}
	}
}

func TestCSharpFixtures(t *testing.T) {
	for _, fx := range csFixtures {
		t.Run(fx.slug, func(t *testing.T) {
			if got := run("Controllers/C.cs", fx.pos); sinks(got) != fx.sink {
				t.Errorf("unsafe: sinks %b, want %b: %v", sinks(got), fx.sink, got)
			}
			if got := run("Controllers/C.cs", fx.neg); sinks(got) != 0 {
				t.Errorf("safe: sinks %b: %v", sinks(got), got)
			}
		})
	}
}

func TestCSharpLexer(t *testing.T) {
	for _, tc := range []struct {
		src  string
		want string
	}{
		{`@"C:\dir\""x"""`, `C:\dir\"x"`},
		{`"a\"b\n"`, "a\"b\n"},
		{"\"\"\"\n    line one\n      two\n    \"\"\"", "line one\n  two"},
		{`"""a "quoted" b"""`, `a "quoted" b`},
	} {
		toks := lexCS(tc.src, 1)
		if toks[0].K != tStr || toks[0].S != tc.want {
			t.Errorf("%s: %q", tc.src, toks[0].S)
		}
	}
	toks := lexCS(`$"a{b}c{{d}}{e:N2}" + $@"x{y,10}" + $$"""{{z}}{w}"""`, 1)
	var holes []string
	for _, tk := range toks {
		for _, p := range tk.Parts {
			if p.K == eBad {
				holes = append(holes, p.S)
			}
		}
	}
	if strings.Join(holes, ",") != "b,e,y,z" {
		t.Fatalf("holes %v", holes)
	}
	toks = lexCS("#if DEBUG\nx\n#endif\n'\\''\n", 1)
	if len(toks) != 3 || toks[0].S != "x" || toks[1].K != tChar || toks[1].S != "'" {
		t.Fatalf("tokens %+v", toks)
	}
}

// Every prefix of a file, as when a file is cut short, parses without
// stopping the parser.
func TestCSharpTruncated(t *testing.T) {
	srcs := []string{csCtrl("string v", csSQL)}
	for _, fx := range csFixtures {
		srcs = append(srcs, fx.pos)
	}
	for i, s := range srcs {
		for k := 0; k <= len(s); k++ {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("source %d cut at %d: %v", i, k, r)
					}
				}()
				parseCS("X.cs", s[:k])
			}()
		}
	}
}

// Parameters of code the framework does not call with request data are not
// sources.
func TestCSharpNotEntries(t *testing.T) {
	src := `using Microsoft.Data.SqlClient;
public class ReportService
{
    public int Count(string table)
    {
        using var cmd = new SqlCommand("SELECT COUNT(*) FROM " + table);
        return (int)cmd.ExecuteScalar();
    }
}
public class AdminController : Controller
{
    [NonAction]
    public int Purge(string table)
    {
        using var cmd = new SqlCommand("DELETE FROM " + table);
        return cmd.ExecuteNonQuery();
    }
    public IActionResult Index() => View();
}
public class ChatHub : Hub
{
    public void Send(string room) { var cmd = new SqlCommand("SELECT * FROM rooms WHERE name = '" + room + "'"); }
}
`
	got := run("Services/ReportService.cs", src)
	if sinks(got) != SQL || len(got) != 1 {
		t.Fatalf("want only the hub method: %v", got)
	}
	for _, f := range got {
		if f.Line != 22 {
			t.Fatalf("finding at line %d: %v", f.Line, got)
		}
	}
}
