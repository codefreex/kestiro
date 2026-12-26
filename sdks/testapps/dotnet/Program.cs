// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// A careless shop in ASP.NET Core. prove.py attacks it. It has no line of the library: the container only sets
// ASPNETCORE_HOSTINGSTARTUPASSEMBLIES.

using System.Diagnostics;
using Newtonsoft.Json;
using Npgsql;

var b = WebApplication.CreateBuilder(args);
b.WebHost.UseUrls("http://0.0.0.0:8000");
b.Logging.SetMinimumLevel(LogLevel.Error);
var app = b.Build();

var u = new Uri(Environment.GetEnvironmentVariable("DATABASE_URL"));
await using var db = NpgsqlDataSource.Create($"Host={u.Host};Port={(u.Port > 0 ? u.Port : 5432)};Database={u.AbsolutePath[1..]};Username={u.UserInfo.Split(':')[0]};Password={u.UserInfo.Split(':')[1]};Maximum Pool Size=8");
var web = new HttpClient();
string docs = Environment.GetEnvironmentVariable("DOCS"), inside = Environment.GetEnvironmentVariable("INSIDE");

async Task<string> Rows(string sql, params string[] values)
{
    await using var c = db.CreateCommand(sql);
    foreach (string v in values) c.Parameters.AddWithValue(v);
    await using var r = await c.ExecuteReaderAsync();
    var o = new List<string>();
    while (await r.ReadAsync()) o.Add(r.GetString(0));
    return string.Join("\n", o);
}

async Task<string> Shell(string line)
{
    using var p = Process.Start(new ProcessStartInfo("sh") { ArgumentList = { "-c", line }, RedirectStandardOutput = true });
    return await p.StandardOutput.ReadToEndAsync();
}

app.Map("/{what}", async (string what, HttpContext ctx) =>
{
    var q = ctx.Request.Query.ToDictionary(x => x.Key, x => x.Value.ToString());
    if (ctx.Request.HasFormContentType) foreach (var x in await ctx.Request.ReadFormAsync()) q[x.Key] = x.Value.ToString();
    else if (ctx.Request.HasJsonContentType()) foreach (var x in await ctx.Request.ReadFromJsonAsync<Dictionary<string, string>>()) q[x.Key] = x.Value;
    string text = what switch
    {
        "hello" => "Hello " + q["name"],
        "items" => await Rows("SELECT name FROM items WHERE id = " + q["id"]),
        "find" => await Rows("SELECT name FROM items WHERE name = $1", q["name"]),
        "ping" => await Shell("echo pinging " + q["host"]),
        "file" => await File.ReadAllTextAsync(Path.Combine(docs, q["name"])),
        "fetch" => await web.GetStringAsync(q["url"]),
        "partners" => await web.GetStringAsync(inside + "/partners"),
        "greet" => Scriban.Template.Parse("Hello " + q["name"]).Render(),
        "load" => JsonConvert.DeserializeObject(q["data"], new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All }).ToString(),
        "note" => "saved " + q["text"].Length,
        _ => throw new InvalidOperationException("no such page"),
    };
    return Results.Text(text);
});
app.Run();
