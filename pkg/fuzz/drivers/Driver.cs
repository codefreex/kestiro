// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Runs a C# fuzz target with the .NET SDK alone. A target is a static method
// FuzzOneInput(byte[] data). Counters that the build adds to the code under
// test say which inputs reach new code.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.RegularExpressions;

internal static class KestiroDriver
{
    private static readonly byte[] Bytes = new byte[] { 0, 1, 0x7f, 0x80, 0xff }.Concat(" \n\"'\\[{(<-09,:=".Select(c => (byte)c)).ToArray();
    private static readonly byte[][] Numbers = new[] { "0", "-1", "255", "256", "65536", "2147483648", "4294967296", "18446744073709551616", "1e999" }
        .Select(s => s.Select(c => (byte)c).ToArray()).ToArray();
    private static readonly Random R = new Random();
    private const int Max = 4096;

    private static Action<byte[]> Load()
    {
        foreach (var t in typeof(KestiroDriver).Assembly.GetTypes())
        {
            var m = t.GetMethod("FuzzOneInput", BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic, null, new[] { typeof(byte[]) }, null);
            if (m != null) return (Action<byte[]>)Delegate.CreateDelegate(typeof(Action<byte[]>), m);
        }
        Console.Error.WriteLine("the target has no static method FuzzOneInput(byte[] data)");
        Environment.Exit(2);
        return null;
    }

    private static void Crash(Exception e)
    {
        Console.WriteLine("KESTIRO-CRASH " + e.GetType().Name + ": " + Regex.Replace(e.Message, @"\s+", " "));
        var root = Directory.GetCurrentDirectory() + "/";
        var all = new List<string>();
        var own = new List<string>();
        foreach (var f in new StackTrace(e, true).GetFrames())
        {
            var m = f.GetMethod();
            if (m == null || m.DeclaringType == typeof(KestiroDriver)) continue;
            var name = ((m.DeclaringType?.FullName ?? "") + "." + m.Name).Replace(" ", "");
            var file = f.GetFileName() ?? "";
            var line = "  at " + name + " " + (file.StartsWith(root) ? file.Substring(root.Length) : file == "" ? "?" : file) + ":" + f.GetFileLineNumber();
            all.Add(line);
            if (file.StartsWith(root)) own.Add(line);
        }
        foreach (var l in (own.Count > 0 ? own : all).Take(30)) Console.WriteLine(l);
        Console.WriteLine("KESTIRO-CRASH-END");
        Console.Out.Flush();
    }

    private static T Pick<T>(IReadOnlyList<T> a) => a[R.Next(a.Count)];

    private static byte[] Mutate(byte[] start, List<byte[]> corpus, List<byte[]> words)
    {
        var d = new List<byte>(start);
        for (var k = 1 + R.Next(4); k > 0; k--)
        {
            var at = R.Next(d.Count + 1);
            switch (R.Next(11))
            {
                case 0 when d.Count > 0: d[R.Next(d.Count)] ^= (byte)(1 << R.Next(8)); break;
                case 1 when d.Count > 0: d[R.Next(d.Count)] = Pick(Bytes); break;
                case 2:
                    var b = new byte[1 + R.Next(8)];
                    R.NextBytes(b);
                    d.InsertRange(at, b);
                    break;
                case 3 when d.Count > 0:
                    var a = R.Next(d.Count);
                    d.RemoveRange(a, Math.Min(1 + R.Next(16), d.Count - a));
                    break;
                case 4 when d.Count > 0:
                    var c = R.Next(d.Count);
                    d.InsertRange(at, d.GetRange(c, Math.Min(1 + R.Next(32), d.Count - c)));
                    break;
                case 5 when words.Count > 0:
                case 6 when words.Count > 0: d.InsertRange(at, Pick(words)); break;
                case 7 when words.Count > 0:
                    var w = Pick(words);
                    d.RemoveRange(at, Math.Min(w.Length, d.Count - at));
                    d.InsertRange(at, w);
                    break;
                case 8 when corpus.Count > 0:
                    var o = Pick(corpus);
                    d.RemoveRange(at, d.Count - at);
                    d.AddRange(o.Skip(R.Next(o.Length + 1)));
                    break;
                case 9:
                    var end = at;
                    while (end < d.Count && d[end] >= 48 && d[end] <= 57) end++;
                    d.RemoveRange(at, end - at);
                    d.InsertRange(at, Pick(Numbers));
                    break;
                case 10 when R.Next(40) == 0:
                    var one = words.Count > 0 && R.Next(2) == 0 ? Pick(words) : new[] { Pick(Bytes) };
                    d.InsertRange(at, Enumerable.Repeat(one, 1 + R.Next(60000 / one.Length)).SelectMany(x => x));
                    return d.ToArray();
            }
        }
        return d.Take(Math.Max(Max, start.Length)).ToArray();
    }

    private static int Main(string[] args)
    {
        // The counters live in one array that every instrumented part shares.
        var hits = new byte[1 << 16];
        AppDomain.CurrentDomain.SetData("kestiro-hits", hits);
        var target = Load();
        if (args[0] == "replay")
        {
            var input = File.ReadAllBytes(args[1]);
            try { target(input); }
            catch (Exception e) { Crash(e); return 77; }
            return 0;
        }
        var state = args[1];
        var limit = TimeSpan.FromSeconds(double.Parse(args[2]));
        var words = File.ReadAllLines(state + "/dict").Where(l => l != "").Select(Convert.FromHexString).ToList();
        var todo = new Stack<byte[]>(Enumerable.Reverse(words));
        foreach (var l in File.ReadAllLines(state + "/first").Where(l => l != "")) todo.Push(Convert.FromHexString(l));
        todo.Push(Array.Empty<byte>());
        foreach (var f in Directory.GetFiles(state + "/corpus").OrderByDescending(x => x)) todo.Push(File.ReadAllBytes(f));
        var corpus = new List<byte[]>();
        var seen = new byte[hits.Length];
        long n = 0;
        int cov = 0, pid = Environment.ProcessId;
        var clock = Stopwatch.StartNew();
        var said = TimeSpan.Zero;
        using var last = new FileStream(state + "/last", FileMode.Create, FileAccess.Write, FileShare.ReadWrite, 0);
        while (true)
        {
            var data = todo.Count > 0 ? todo.Pop() : Mutate(R.Next(3) == 0 ? Pick(corpus) : corpus[Math.Max(0, corpus.Count - 1 - R.Next(8))], corpus, words);
            last.Position = 0;
            last.Write(data, 0, data.Length);
            last.SetLength(data.Length);
            n++;
            Array.Clear(hits, 0, hits.Length);
            try { target((byte[])data.Clone()); }
            catch (Exception e)
            {
                File.WriteAllBytes(state + "/art/crash-" + n, data);
                Crash(e);
                Console.WriteLine("#" + n + " cov: " + cov + "\nstat::number_of_executed_units: " + n);
                return 77;
            }
            var fresh = false;
            for (var i = 0; i < hits.Length; i++)
            {
                if (hits[i] == 0) continue;
                var bit = (byte)(hits[i] == 1 ? 1 : hits[i] < 8 ? 2 : 4);
                if ((seen[i] & bit) != 0) continue;
                if (seen[i] == 0) cov++;
                seen[i] |= bit;
                fresh = true;
            }
            if (fresh || corpus.Count == 0)
            {
                corpus.Add(data);
                File.WriteAllBytes(state + "/corpus/in-" + pid + "-" + n, data);
            }
            if (clock.Elapsed - said > TimeSpan.FromSeconds(2))
            {
                said = clock.Elapsed;
                Console.WriteLine("#" + n + " cov: " + cov);
            }
            if (clock.Elapsed > limit) break;
        }
        Console.WriteLine("#" + n + " cov: " + cov + "\nstat::number_of_executed_units: " + n);
        return 0;
    }
}
