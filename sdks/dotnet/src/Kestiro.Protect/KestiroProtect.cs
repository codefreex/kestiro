// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
using System.IO.Pipelines;
using System.Text.Json;
using Kestiro.Protect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;

[assembly: HostingStartup(typeof(KestiroStartup))]

namespace Kestiro.Protect;

/// <summary>Raised by a dangerous call that must not happen. The visitor gets the answer 403.</summary>
public sealed class KestiroBlocked(string title, string eventId) : Exception($"blocked by Kestiro: {title} (event {eventId})")
{
    /// <summary>Finds the attack again in Kestiro.</summary>
    public string EventId => eventId;
}

/// <summary>Protects this app from the inside.</summary>
public static class KestiroProtect
{
    /// <summary>The version of this library.</summary>
    public const string Version = Protector.Version;

    private static readonly object Gate = new();
    private static bool started;

    internal static Protector? On { get; private set; }

    /// <summary>
    /// Starts the library once. It reads KESTIRO_APP_URL, KESTIRO_APP_TOKEN, KESTIRO_APP_MODE and KESTIRO_APP_CACHE. The
    /// app starts in every case: when the library cannot start, it says so once.
    /// </summary>
    public static void Start()
    {
        lock (Gate)
        {
            if (started) return;
            started = true;
            if (Protector.Setting("KESTIRO_APP_PROTECT").Equals("off", StringComparison.OrdinalIgnoreCase)) return;
            try
            {
                var p = new Protector(Protector.Setting("KESTIRO_APP_URL"), Protector.Setting("KESTIRO_APP_TOKEN"), Protector.Setting("KESTIRO_APP_MODE"),
                    Protector.Setting("KESTIRO_APP_CACHE"));
                Hooks.Install(p);
                p.Start();
                On = p;
            }
            catch (Exception e)
            {
                Console.Error.WriteLine("kestiro: the app runs without protection: " + e.Message);
            }
        }
    }

    /// <summary>Names the signed-in user of this request, for the record of an attack.</summary>
    public static void SetUser(string user)
    {
        if (Hooks.Request is { } rq) rq.User = Text.Clip(user, 200);
    }

    /// <summary>Reports whether Stop agents is on.</summary>
    public static bool Stopped => On?.Config.Stopped ?? false;

    /// <summary>Checks every request. Call it before all other parts of the app. It does nothing the second time.</summary>
    public static IApplicationBuilder UseKestiroProtect(this IApplicationBuilder app)
    {
        Start();
        return On is { } p ? app.Use(next => new Watcher(p, next).Run) : app;
    }
}

/// <summary>Starts the library without a change to the app: ASPNETCORE_HOSTINGSTARTUPASSEMBLIES=Kestiro.Protect.</summary>
public sealed class KestiroStartup : IHostingStartup, IStartupFilter
{
    /// <inheritdoc />
    public void Configure(IWebHostBuilder builder)
    {
        KestiroProtect.Start();
        builder.ConfigureServices(s => s.Insert(0, ServiceDescriptor.Singleton<IStartupFilter>(this)));
    }

    /// <inheritdoc />
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.UseKestiroProtect();
        next(app);
    };
}

/// <summary>Checks each request and answers it when it, or a call it leads to, must not run.</summary>
internal sealed class Watcher(Protector p, RequestDelegate next)
{
    private static readonly object Key = new();

    public async Task Run(HttpContext ctx)
    {
        if (p.Config.Off || !ctx.Items.TryAdd(Key, true))
        {
            await next(ctx);
            return;
        }
        WebRequestInfo? rq = null;
        Dictionary<string, object?>? stop = null;
        bool agentStopped = false;
        try
        {
            rq = Read(ctx);
            agentStopped = p.AgentStopped(rq);
            if (!agentStopped) stop = p.Request(rq, rq.Inputs(), true);
        }
        catch (Exception e)
        {
            // A fault in this library must never break the app.
            p.Log("a check failed: " + e.Message);
        }
        if (agentStopped)
        {
            ctx.Response.StatusCode = 403;
            ctx.Response.ContentType = "text/plain; charset=utf-8";
            await ctx.Response.WriteAsync("Stop agents is on. This agent's request was not run.");
            return;
        }
        if (stop != null)
        {
            await Refuse(ctx, stop);
            return;
        }
        if (rq == null)
        {
            await next(ctx);
            return;
        }
        IHttpResponseBodyFeature? body = ctx.Features.Get<IHttpResponseBodyFeature>();
        rq.Stopped = () =>
        {
            // The visitor gets the answer below. Nothing that the app writes from here on is sent.
            if (!ctx.Response.HasStarted) ctx.Features.Set<IHttpResponseBodyFeature>(new Nowhere());
        };
        if (ctx.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody ?? rq.Length != 0) ctx.Request.Body = new BodyCopy(ctx.Request.Body, p, rq);
        Hooks.Request = rq;
        try
        {
            await next(ctx);
        }
        catch (Exception) when (rq.Stop != null)
        {
            // Answered below.
        }
        finally
        {
            Hooks.Request = null;
        }
        if (rq.Stop == null) return;
        ctx.Features.Set(body);
        await Refuse(ctx, rq.Stop);
    }

    private static WebRequestInfo Read(HttpContext ctx)
    {
        HttpRequest q = ctx.Request;
        var rq = new WebRequestInfo(q.Method, (q.PathBase + q.Path).Value ?? "/");
        string raw = ctx.Features.Get<IHttpRequestFeature>()?.RawTarget ?? "";
        int i = raw.IndexOf('?');
        raw = i < 0 ? raw : raw[..i];
        rq.Add("path", "", raw.Starts("/") ? raw : rq.Path);
        if (q.QueryString.HasValue) rq.AddForm("query", q.QueryString.Value![1..]);
        foreach ((string name, Microsoft.Extensions.Primitives.StringValues values) in q.Headers)
        {
            foreach (string? v in values) if (v != null) rq.Header(name, v);
        }
        rq.Authorize(q.Headers.Authorization.ToString(), new[] { "X-Api-Key", "Api-Key", "X-Auth-Token" }.Select(h => q.Headers[h].ToString()).FirstOrDefault(h => h.Length > 0) ?? "");
        System.Net.IPAddress? ip = ctx.Connection.RemoteIpAddress;
        rq.ClientIp = (ip is { IsIPv4MappedToIPv6: true } ? ip.MapToIPv4() : ip)?.ToString() ?? "";
        rq.SignedIn = () => ctx.User?.Identity is { IsAuthenticated: true } u ? u.Name : null;
        return rq;
    }

    private static async Task Refuse(HttpContext ctx, Dictionary<string, object?> stop)
    {
        if (ctx.Response.HasStarted)
        {
            ctx.Abort(); // part of the answer is out already; it must not look complete
            return;
        }
        bool html = ctx.Request.Headers.Accept.ToString().Contains("text/html");
        ctx.Response.Clear();
        ctx.Response.StatusCode = 403;
        ctx.Response.Headers.CacheControl = "no-store";
        ctx.Response.ContentType = html ? "text/html; charset=utf-8" : "application/json";
        string id = (string)stop["id"]!;
        await ctx.Response.WriteAsync(html
            ? $"<!doctype html><title>Request blocked</title><h1>Request blocked</h1><p>This request looked like an attack, so it was stopped. Reference: {id}</p>"
            : JsonSerializer.Serialize(new Dictionary<string, string> { ["error"] = "This request was blocked.", ["reference"] = id }));
    }
}

/// <summary>Takes what an app writes after its request was blocked.</summary>
internal sealed class Nowhere : IHttpResponseBodyFeature
{
    public Stream Stream => Stream.Null;

    public PipeWriter Writer { get; } = PipeWriter.Create(Stream.Null);

    public Task CompleteAsync() => Task.CompletedTask;

    public void DisableBuffering()
    {
    }

    public Task SendFileAsync(string path, long offset, long? count, CancellationToken cancellationToken = default) => Task.CompletedTask;

    public Task StartAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
}

/// <summary>Keeps a copy of the body while the app reads it, and checks it when it is complete.</summary>
internal sealed class BodyCopy(Stream from, Protector p, WebRequestInfo rq) : Stream
{
    private int Seen(ReadOnlySpan<byte> b)
    {
        Dictionary<string, object?>? stop = null;
        try
        {
            if (rq.Body(b, p.Config.MaxBody)) stop = p.Request(rq, rq.BodyInputs(), false);
        }
        catch (Exception e)
        {
            p.Log("a check failed: " + e.Message);
        }
        if (stop != null) Hooks.Refuse(rq, stop);
        return b.Length;
    }

    public override bool CanRead => from.CanRead;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => from.Length;

    public override long Position
    {
        get => from.Position;
        set => throw new NotSupportedException();
    }

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) => Seen(buffer.AsSpan(offset, from.Read(buffer, offset, count)));

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        int n = await from.ReadAsync(buffer, cancellationToken);
        return buffer.Length == 0 ? n : Seen(buffer.Span[..n]);
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
