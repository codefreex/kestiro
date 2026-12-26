// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
using System.Data.Common;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.CompilerServices;
using HarmonyLib;
using Microsoft.Win32.SafeHandles;

namespace Kestiro.Protect;

/// <summary>Places a look in front of the calls an attacker wants to reach: databases, programs, files, web requests, templates and type names in data.</summary>
internal static class Hooks
{
    private static readonly Harmony Harmony = new("io.kestiro.protect");
    private static readonly AsyncLocal<WebRequestInfo?> Current = new();
    private static readonly string Platform = OperatingSystem.IsWindows() ? "windows" : "linux";
    private static Protector on = null!;

    // The library's own work, such as looking up a name, is not a call of the app.
    [ThreadStatic]
    private static bool busy;

    public static WebRequestInfo? Request
    {
        get => busy ? null : Current.Value;
        set => Current.Value = value;
    }

    // What happens in front of a call ---------------------------------------------------------------------------------

    private static void Check(WebRequestInfo rq, Call c)
    {
        Dictionary<string, object?>? stop;
        busy = true;
        try
        {
            stop = on.Call(rq, c);
        }
        catch (Exception e)
        {
            // A fault in this library must never break the app.
            on.Log("a check failed: " + e.Message);
            return;
        }
        finally
        {
            busy = false;
        }
        if (stop != null) Refuse(rq, stop);
    }

    public static void Refuse(WebRequestInfo rq, Dictionary<string, object?> stop)
    {
        rq.Stop = stop;
        rq.Stopped();
        throw new KestiroBlocked((string)stop["title"]!, (string)stop["id"]!);
    }

    private static void Statement(WebRequestInfo rq, object command, string? sql)
    {
        if (string.IsNullOrEmpty(sql) || ReferenceEquals(sql, rq.LastSql)) return;
        string t = command.GetType().FullName ?? "";
        string dialect = t.Starts("Npgsql.") ? "postgres" : t.Contains("MySql") ? "mysql" : t.Contains("Sqlite", StringComparison.OrdinalIgnoreCase) ? "sqlite"
            : t.Contains("SqlClient") ? "mssql" : "";
        Check(rq, new Call("sql", sql) { Dialect = dialect });
        rq.LastSql = sql; // a refused statement is refused every time
    }

    private static void Sql(DbCommand __instance)
    {
        if (Request is { } rq) Statement(rq, __instance, __instance.CommandText);
    }

    private static void Batch(DbBatch __instance)
    {
        if (Request is not { } rq) return;
        foreach (DbBatchCommand c in __instance.BatchCommands) Statement(rq, __instance, c.CommandText);
    }

    private static void Program(Process __instance)
    {
        if (Request is not { } rq || __instance.StartInfo is not { FileName.Length: > 0 } i) return;
        List<string> args = [i.FileName, .. i.ArgumentList.Count > 0 ? i.ArgumentList.ToList() : Split(i.Arguments)];
        Check(rq, new Call("shell", "") { Args = args, Platform = Platform });
    }

    /// <summary>Takes a line of arguments apart as .NET and Windows programs do.</summary>
    internal static List<string> Split(string s)
    {
        var o = new List<string>();
        for (int i = 0; i < s.Length;)
        {
            if (s[i] is ' ' or '\t')
            {
                i++;
                continue;
            }
            var b = new System.Text.StringBuilder();
            bool quoted = false;
            for (; i < s.Length && (quoted || s[i] is not (' ' or '\t')); i++)
            {
                int slashes = 0;
                while (i < s.Length && s[i] == '\\')
                {
                    slashes++;
                    i++;
                }
                bool quote = i < s.Length && s[i] == '"';
                b.Append('\\', quote ? slashes / 2 : slashes);
                if (i >= s.Length) break;
                if (!quote)
                {
                    if (!quoted && s[i] is (' ' or '\t')) break;
                    b.Append(s[i]);
                }
                else if (slashes % 2 == 1) b.Append('"');
                else quoted = !quoted;
            }
            o.Add(b.ToString());
        }
        return o;
    }

    private static void OneFile(string __0)
    {
        if (__0 != null && Request is { } rq) Check(rq, new Call("file", __0));
    }

    private static void TwoFiles(string __0, string __1)
    {
        OneFile(__0);
        OneFile(__1);
    }

    private static readonly ConditionalWeakTable<HttpRequestMessage, Uri> Before = new();

    /// <summary>Sees each step of a web request, so also the ones a server sends it to.</summary>
    private static void Web(HttpRequestMessage __0)
    {
        if (__0?.RequestUri is not { IsAbsoluteUri: true } u || Request is not { } rq) return;
        if (Before.TryGetValue(__0, out Uri? last))
        {
            if (last == u) return; // the same step again, for example to sign in
            if (Protector.Chose(rq, last.IdnHost)) rq.AddLate(new Input("redirect", "location", u.OriginalString));
        }
        Before.AddOrUpdate(__0, u);
        string host = u.IdnHost;
        List<string> found = [];
        // Only a host that the request chose is looked up here.
        if (u.HostNameType == UriHostNameType.Dns && Protector.Chose(rq, host))
        {
            busy = true;
            try
            {
                foreach (IPAddress a in Dns.GetHostAddresses(host)) found.Add(a.ToString());
            }
            catch (Exception e) when (e is SocketException or ArgumentException)
            {
                // The request itself will fail in the same way.
            }
            finally
            {
                busy = false;
            }
        }
        Check(rq, new Call("web", u.OriginalString.Contains("://") ? u.OriginalString : u.AbsoluteUri) { Resolved = found });
    }

    private static void Template(object?[] __args)
    {
        if (Request is { } rq && Array.Find(__args, a => a is string) is string s) Check(rq, new Call("template", s));
    }

    private static void TypeName(string __0, string __1)
    {
        if (Request is { } rq && !string.IsNullOrEmpty(__1)) Check(rq, new Call("deserialize", string.IsNullOrEmpty(__0) ? __1 : __1 + ", " + __0) { Format = "dotnet" });
    }

    private static void Yaml(object?[] __args)
    {
        if (Request is { } rq && Array.Find(__args, a => a is string) is string s) Check(rq, new Call("deserialize", s) { Format = "yaml" });
    }

    // Placing them ----------------------------------------------------------------------------------------------------

    private const BindingFlags All = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;

    private static int Put(IEnumerable<MethodBase> methods, string check)
    {
        var prefix = new HarmonyMethod(typeof(Hooks).GetMethod(check, BindingFlags.NonPublic | BindingFlags.Static));
        int n = 0;
        foreach (MethodBase m in methods)
        {
            if (m.IsAbstract || m.ContainsGenericParameters) continue;
            try
            {
                Harmony.Patch(m, prefix);
                n++;
            }
            catch (Exception e)
            {
                on.Log($"{m.DeclaringType}.{m.Name} is not watched: {e.Message}");
            }
        }
        return n;
    }

    private static IEnumerable<MethodBase> Methods(Type? t, string names, Func<ParameterInfo[], bool>? fits = null) =>
        t == null ? [] : t.GetMethods(All).Where(m => names.Split('|').Contains(m.Name) && (fits == null || fits(m.GetParameters())));

    public static void Install(Protector p)
    {
        on = p;
        Need(Put(Methods(typeof(Process), "Start", a => a.Length == 0), nameof(Program)), "programs");
        Need(Put(Methods(typeof(SafeFileHandle), "Open", a => a.Length > 2 && a[0].ParameterType == typeof(string) && a[1].ParameterType == typeof(FileMode)), nameof(OneFile)), "files");
        Type? fs = typeof(File).Assembly.GetType("System.IO.FileSystem");
        static bool One(ParameterInfo[] a) => a.Length > 0 && a[0].ParameterType == typeof(string) && (a.Length == 1 || a[1].ParameterType != typeof(string));
        static bool Two(ParameterInfo[] a) => a.Length > 1 && a[0].ParameterType == typeof(string) && a[1].ParameterType == typeof(string);
        Put(Methods(fs, "DeleteFile|RemoveDirectory|CreateDirectory", One), nameof(OneFile));
        Put(Methods(fs, "CopyFile|MoveFile|ReplaceFile", Two), nameof(TwoFiles));
        Put(Methods(typeof(Directory), "InternalEnumeratePaths|GetFiles|EnumerateFiles|EnumerateFileSystemEntries", One), nameof(OneFile));
        Type? stage = typeof(HttpClient).Assembly.GetType("System.Net.Http.HttpMessageHandlerStage");
        int web = stage == null ? 0 : Put(Types(typeof(HttpClient).Assembly).Where(t => t.IsSubclassOf(stage) && t.Name.Ends("ConnectionHandler"))
            .SelectMany(t => Methods(t, "SendAsync", a => a.Length > 0 && a[0].ParameterType == typeof(HttpRequestMessage))), nameof(Web));
        if (web == 0) web = Put(Methods(typeof(SocketsHttpHandler), "Send|SendAsync"), nameof(Web));
        Need(web, "web requests");
        AppDomain.CurrentDomain.AssemblyLoad += (_, e) => Watch(e.LoadedAssembly);
        foreach (Assembly a in AppDomain.CurrentDomain.GetAssemblies()) Watch(a);
    }

    private static void Need(int n, string what)
    {
        if (n == 0) Console.Error.WriteLine($"kestiro: {what} are not watched on this version of .NET");
    }

    private static readonly HashSet<string> Seen = [];

    // Packages: the type, its methods, and the check.
    private static readonly (string Assembly, string Type, string Methods, string Check)[] Packages =
    [
        ("Newtonsoft.Json", "Newtonsoft.Json.Serialization.DefaultSerializationBinder", "BindToType", nameof(TypeName)),
        ("System.Runtime.Serialization.Formatters", "System.Runtime.Serialization.Formatters.Binary.ObjectReader", "Bind", nameof(TypeName)),
        ("Scriban", "Scriban.Template", "Parse|ParseLiquid", nameof(Template)),
        ("DotLiquid", "DotLiquid.Template", "Parse", nameof(Template)),
        ("Fluid", "Fluid.FluidParser", "TryParse|Parse", nameof(Template)),
        ("Fluid", "Fluid.FluidParserExtensions", "TryParse|Parse", nameof(Template)),
        ("Handlebars", "HandlebarsDotNet.Handlebars", "Compile", nameof(Template)),
        ("Handlebars", "HandlebarsDotNet.Handlebars+HandlebarsEnvironment", "Compile", nameof(Template)),
        ("Stubble.Core", "Stubble.Core.StubbleVisitorRenderer", "Render|RenderAsync", nameof(Template)),
    ];

    private static void Watch(Assembly a)
    {
        try
        {
            string name = a.GetName().Name ?? "";
            if (a.IsDynamic || a == typeof(Hooks).Assembly || a == typeof(Harmony).Assembly) return;
            lock (Seen) if (!Seen.Add(a.FullName ?? name)) return;
            foreach ((string assembly, string type, string methods, string check) in Packages)
            {
                if (name == assembly) Put(Methods(a.GetType(type), methods, check == nameof(TypeName) ? x => x.Length == 2 : x => x.Any(y => y.ParameterType == typeof(string))), check);
            }
            // Every database driver has its own kind of DbCommand.
            if (name == "System.Data.Common" || !a.GetReferencedAssemblies().Any(r => r.Name is "System.Data.Common" or "netstandard" or "System.Data")) return;
            foreach (Type t in Types(a))
            {
                bool batch = t.IsSubclassOf(typeof(DbBatch));
                if (batch || t.IsSubclassOf(typeof(DbCommand)))
                {
                    Put(t.GetMethods(All).Where(m => !m.IsStatic && m.Name.Starts("Execute")), batch ? nameof(Batch) : nameof(Sql));
                }
            }
        }
        catch (Exception e)
        {
            on.Log($"{a.GetName().Name} is not watched: {e.Message}");
        }
    }

    private static IEnumerable<Type> Types(Assembly a)
    {
        try
        {
            return a.GetTypes();
        }
        catch (ReflectionTypeLoadException e)
        {
            return e.Types.OfType<Type>();
        }
    }
}
