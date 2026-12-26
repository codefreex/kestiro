// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
using System.Globalization;

namespace Kestiro.Protect;

/// <summary>Reads addresses without looking anything up.</summary>
internal static class Net
{
    public static readonly HashSet<string> MetadataHosts = ["metadata", "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal"];

    private static readonly byte[][] Metadata =
        new[] { "169.254.169.254", "169.254.170.2", "169.254.170.23", "100.100.100.200", "fd00:ec2::254", "fd00:ec2::23" }.Select(x => Ip(x)!).ToArray();

    private static readonly (byte[] Net, int Bits)[] Internal =
        new[]
        {
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "198.18.0.0/15", "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8",
            "192.0.0.0/24", "224.0.0.0/3", "::1/128", "::/128", "fc00::/7", "fe80::/10", "ff00::/8",
        }
        .Select(x => (Ip(x.Split('/')[0])!, int.Parse(x.Split('/')[1], CultureInfo.InvariantCulture))).ToArray();

    /// <summary>The 4 or 16 bytes of a written address, or null. An IPv4 address inside IPv6 is the IPv4 address.</summary>
    public static byte[]? Ip(string h)
    {
        if (!h.Contains(':')) return Ip4(h);
        int p = h.IndexOf('%');
        if (p >= 0) h = h[..p];
        h = Text.Lower(h);
        if (h.Contains('.'))
        {
            int c = h.LastIndexOf(':');
            byte[]? b = Ip4(h[(c + 1)..]);
            if (b == null) return null;
            h = string.Create(CultureInfo.InvariantCulture, $"{h[..(c + 1)]}{b[0] << 8 | b[1]:x}:{b[2] << 8 | b[3]:x}");
        }
        int gap = h.At("::");
        if (gap >= 0 && h.At("::", gap + 1) >= 0) return null;
        string[] left = Split(gap < 0 ? h : h[..gap]), right = Split(gap < 0 ? "" : h[(gap + 2)..]);
        if (gap < 0 ? left.Length != 8 : left.Length + right.Length > 7) return null;
        byte[] o = new byte[16];
        for (int i = 0; i < left.Length; i++) if (!Group(o, i, left[i])) return null;
        for (int i = 0; i < right.Length; i++) if (!Group(o, 8 - right.Length + i, right[i])) return null;
        for (int i = 0; i < 10; i++) if (o[i] != 0) return o;
        return o[10] == 255 && o[11] == 255 ? o[12..] : o;
    }

    private static string[] Split(string s) => s.Length == 0 ? [] : s.Split(':');

    private static bool Group(byte[] o, int i, string g)
    {
        if (g.Length is 0 or > 4 || !g.All(char.IsAsciiHexDigit)) return false;
        int v = Convert.ToInt32(g, 16);
        o[2 * i] = (byte)(v >> 8);
        o[2 * i + 1] = (byte)v;
        return true;
    }

    private static bool Digits(string s, int most) => s.Length > 0 && s.Length <= most && s.All(char.IsAsciiDigit);

    private static byte[]? Ip4(string h)
    {
        string[] p = h.Split('.');
        if (p.Length != 4) return null;
        byte[] o = new byte[4];
        for (int i = 0; i < 4; i++)
        {
            if (!Digits(p[i], 3) || p[i].Length > 1 && p[i][0] == '0') return null;
            int v = int.Parse(p[i], CultureInfo.InvariantCulture);
            if (v > 255) return null;
            o[i] = (byte)v;
        }
        return o;
    }

    /// <summary>The forms old network code accepts: 2130706433, 0x7f000001, 0177.0.0.1 and 127.1.</summary>
    public static byte[]? Loose(string h)
    {
        string[] parts = h.Split('.');
        if (parts.Length > 4) return null;
        long o = 0;
        for (int i = 0; i < parts.Length; i++)
        {
            string p = parts[i];
            long v;
            if (p.Length > 12) return null;
            if (p.Starts("0x") && p.Length > 2 && p[2..].All(char.IsAsciiHexDigit)) v = Convert.ToInt64(p[2..], 16);
            else if (p.Length > 1 && p[0] == '0' && p.All(c => c is >= '0' and <= '7')) v = Convert.ToInt64(p, 8);
            else if (Digits(p, 12) && (p == "0" || p[0] != '0')) v = long.Parse(p, CultureInfo.InvariantCulture);
            else return null;
            bool last = i == parts.Length - 1;
            if (v > (last ? (1L << 32 - 8 * i) - 1 : 255)) return null;
            o |= last ? v : v << 24 - 8 * i;
        }
        return [(byte)(o >> 24), (byte)(o >> 16), (byte)(o >> 8), (byte)o];
    }

    /// <summary>metadata, internal or "" for a public address.</summary>
    public static string Kind(byte[] b)
    {
        foreach (byte[] m in Metadata) if (b.AsSpan().SequenceEqual(m)) return "metadata";
        if (b.Length == 16)
        {
            byte[]? inner = b[0] == 0 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b ? b[12..] : b[0] == 0x20 && b[1] == 2 ? b[2..6] : null;
            string c = inner == null ? "" : Kind(inner);
            if (c.Length > 0) return c;
        }
        foreach ((byte[] net, int bits) in Internal) if (Inside(b, net, bits)) return "internal";
        return "";
    }

    private static bool Inside(byte[] b, byte[] net, int bits)
    {
        if (b.Length != net.Length) return false;
        for (int i = 0; bits > 0; i++, bits -= 8)
        {
            int mask = bits >= 8 ? 255 : 0xff00 >> bits & 255;
            if ((b[i] & mask) != (net[i] & mask)) return false;
        }
        return true;
    }

    /// <summary>The host of an address that names its scheme, with \ read as / as web clients do.</summary>
    public static string HostOf(string address)
    {
        string s = Text.TrimLeft(address[(address.IndexOf(':') + 1)..].Replace('\\', '/'), "/");
        int i = Text.IndexOfAny(s, "/?#");
        if (i >= 0) s = s[..i];
        s = s[(s.LastIndexOf('@') + 1)..];
        if (s.Starts("["))
        {
            i = s.IndexOf(']');
            if (i > 0) return Text.Lower(s[1..i]);
        }
        i = s.IndexOf(':');
        if (i >= 0) s = s[..i];
        s = Text.Lower(Text.PercentDecode(s));
        return s.Ends(".") ? s[..^1] : s;
    }

    public static string HostPort(string u)
    {
        int i = u.At("://");
        if (i >= 0) u = u[(i + 3)..];
        i = Text.IndexOfAny(u, "/?#\\");
        if (i >= 0) u = u[..i];
        return u[(u.LastIndexOf('@') + 1)..];
    }
}
