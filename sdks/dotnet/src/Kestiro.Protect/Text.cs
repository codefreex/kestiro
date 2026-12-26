// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
using System.Text;
using System.Text.RegularExpressions;

namespace Kestiro.Protect;

/// <summary>The text helpers the rules share. Every comparison is by code unit, never by culture.</summary>
internal static class Text
{
    private static readonly UTF8Encoding Exact = new(false, true);

    public static int At(this string s, string x, int from = 0) => s.IndexOf(x, from, StringComparison.Ordinal);

    public static bool Starts(this string s, string x) => s.StartsWith(x, StringComparison.Ordinal);

    public static bool Ends(this string s, string x) => s.EndsWith(x, StringComparison.Ordinal);

    public static string Lower(string s)
    {
        foreach (char c in s)
        {
            if (c is >= 'A' and <= 'Z')
            {
                return string.Create(s.Length, s, static (b, x) =>
                {
                    for (int i = 0; i < b.Length; i++) b[i] = x[i] is >= 'A' and <= 'Z' ? (char)(x[i] + 32) : x[i];
                });
            }
        }
        return s;
    }

    public static string Clip(string s, int n) => s.Length <= n ? s : s[..n];

    /// <summary>A value no rule can match: letters, digits, - and _ only.</summary>
    public static bool Plain(string s)
    {
        foreach (char c in s) if (!(char.IsAsciiLetterOrDigit(c) || c is '_' or '-')) return false;
        return true;
    }

    /// <summary>
    /// The rules are written for engines that know only ASCII classes and read $ as the end of the text. No request can
    /// make a rule run for long.
    /// </summary>
    public static Regex Pattern(string p)
    {
        var b = new StringBuilder();
        bool set = false;
        for (int i = 0; i < p.Length; i++)
        {
            char c = p[i];
            if (c == '\\' && i + 1 < p.Length)
            {
                char d = p[++i];
                b.Append(d switch
                {
                    'd' => set ? "0-9" : "[0-9]",
                    'w' => set ? "0-9A-Za-z_" : "[0-9A-Za-z_]",
                    's' when !set => "[ \\t\\n\\v\\f\\r]",
                    'D' when !set => "[^0-9]",
                    'W' when !set => "[^0-9A-Za-z_]",
                    'S' when !set => "[^ \\t\\n\\v\\f\\r]",
                    _ => "\\" + d,
                });
            }
            else if (c == '$' && !set) b.Append("\\z");
            else
            {
                if (c == '[' && set) b.Append('\\'); // .NET subtracts classes; the rules do not
                if (c == '[') set = true;
                if (c == ']') set = false;
                b.Append(c);
            }
        }
        return new Regex(b.ToString(), RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));
    }

    private static int Hex(string s, int from, int to)
    {
        if (to > s.Length) return -1;
        int v = 0;
        for (int i = from; i < to; i++)
        {
            if (!char.IsAsciiHexDigit(s[i])) return -1;
            v = v * 16 + (s[i] <= '9' ? s[i] - '0' : (s[i] | 32) - 'a' + 10);
        }
        return v;
    }

    public static string PercentDecode(string s)
    {
        if (!s.Contains('%')) return s;
        byte[] b = new byte[s.Length * 3];
        int n = 0;
        for (int i = 0; i < s.Length;)
        {
            if (s[i] == '%')
            {
                int v = i + 1 < s.Length && (s[i + 1] | 32) == 'u' ? Hex(s, i + 2, i + 6) : -1;
                if (v >= 0)
                {
                    n += Encoding.UTF8.GetBytes([(char)v], b.AsSpan(n));
                    i += 6;
                    continue;
                }
                v = Hex(s, i + 1, i + 3);
                if (v >= 0)
                {
                    b[n++] = (byte)v;
                    i += 3;
                    continue;
                }
            }
            int len = i + 1 < s.Length && char.IsSurrogatePair(s[i], s[i + 1]) ? 2 : 1;
            n += Encoding.UTF8.GetBytes(s.AsSpan(i, len), b.AsSpan(n));
            i += len;
        }
        // Old path decoders accepted these long forms of . / and \.
        int m = 0;
        for (int i = 0; i < n; i++)
        {
            int x = b[i], y = i + 1 < n ? b[i + 1] : 0, z = i + 2 < n ? b[i + 2] : 0;
            if (x == 0xc0 && (y == 0xae || y == 0xaf))
            {
                b[m++] = (byte)(y == 0xae ? '.' : '/');
                i++;
            }
            else if (x == 0xc1 && y == 0x9c)
            {
                b[m++] = (byte)'\\';
                i++;
            }
            else if (x == 0xe0 && y == 0x80 && (z == 0xae || z == 0xaf))
            {
                b[m++] = (byte)(z == 0xae ? '.' : '/');
                i += 2;
            }
            else b[m++] = b[i];
        }
        return Encoding.UTF8.GetString(b, 0, m);
    }

    public static string FoldWide(string s) =>
        s.Replace('\uff0e', '.').Replace('\uff0f', '/').Replace('\uff3c', '\\').Replace('\u2215', '/').Replace('\u2216', '\\');

    public static string Collapse(string s)
    {
        var b = new StringBuilder(s.Length);
        bool gap = false;
        foreach (char c in s)
        {
            if (c is ' ' or (>= '\t' and <= '\r') or '\u00a0')
            {
                gap = true;
                continue;
            }
            if (gap && b.Length > 0) b.Append(' ');
            gap = false;
            b.Append(c);
        }
        return b.ToString();
    }

    public static string Compact(string s)
    {
        var b = new StringBuilder(s.Length);
        foreach (char c in s) if (c > ' ' && c != 0x7f && c != 0xa0) b.Append(c);
        return b.ToString();
    }

    /// <summary>Turns a SQL comment into a space and keeps the body of a MySQL one that the database runs.</summary>
    public static string StripSqlComments(string s)
    {
        var b = new StringBuilder();
        while (true)
        {
            int i = s.At("/*");
            if (i < 0) return b.Append(s).ToString();
            b.Append(s, 0, i).Append(' ');
            int j = s.At("*/", i + 2);
            string body = s[(i + 2)..(j < 0 ? s.Length : j)];
            if (body.Starts("!")) b.Append(TrimLeft(body[1..], "0123456789")).Append(' ');
            if (j < 0) return b.ToString();
            s = s[(j + 2)..];
        }
    }

    public static string TrimLeft(string s, string chars)
    {
        int i = 0;
        while (i < s.Length && chars.Contains(s[i])) i++;
        return s[i..];
    }

    public static int IndexOfAny(string s, string chars) => s.AsSpan().IndexOfAny(chars);

    /// <summary>The text of these bytes, or null when they are not text.</summary>
    public static string? Utf8(byte[] b)
    {
        try
        {
            return Exact.GetString(b);
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
    }

    /// <summary>The bytes of base64 with or without its padding, or null.</summary>
    public static byte[]? Base64(string s)
    {
        s = s.Replace('-', '+').Replace('_', '/').TrimEnd('=');
        byte[] b = new byte[s.Length];
        return Convert.TryFromBase64String(s.PadRight((s.Length + 3) / 4 * 4, '='), b, out int n) ? b[..n] : null;
    }
}
