// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.protect;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/** Reads addresses without looking anything up. */
final class Net {
    private Net() {}

    static final Set<String> METADATA_HOSTS = new HashSet<>(Arrays.asList("metadata", "metadata.google.internal", "metadata.goog",
        "instance-data", "instance-data.ec2.internal"));
    private static final Pattern GROUP = Pattern.compile("[0-9a-f]{1,4}");
    private static final byte[][] METADATA = all("169.254.169.254", "169.254.170.2", "169.254.170.23", "100.100.100.200",
        "fd00:ec2::254", "fd00:ec2::23");
    private static final String[] INTERNAL = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "198.18.0.0/15",
        "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8", "192.0.0.0/24", "224.0.0.0/3", "::1/128", "::/128", "fc00::/7", "fe80::/10", "ff00::/8"};
    private static final byte[][] NETS = new byte[INTERNAL.length][];
    private static final int[] BITS = new int[INTERNAL.length];

    static {
        for (int i = 0; i < INTERNAL.length; i++) {
            int j = INTERNAL[i].indexOf('/');
            NETS[i] = ip(INTERNAL[i].substring(0, j));
            BITS[i] = Integer.parseInt(INTERNAL[i].substring(j + 1));
        }
    }

    private static byte[][] all(String... a) {
        byte[][] out = new byte[a.length][];
        for (int i = 0; i < a.length; i++) out[i] = ip(a[i]);
        return out;
    }

    /** The 4 or 16 bytes of a written address, or null. An IPv4 address inside IPv6 is the IPv4 address. */
    static byte[] ip(String h) {
        if (h.indexOf(':') < 0) return ip4(h);
        int p = h.indexOf('%');
        if (p >= 0) h = h.substring(0, p);
        h = Text.lower(h);
        int dot = h.indexOf('.');
        if (dot >= 0) {
            int c = h.lastIndexOf(':');
            byte[] b = ip4(h.substring(c + 1));
            if (b == null) return null;
            h = h.substring(0, c + 1) + Integer.toHexString((b[0] & 255) << 8 | b[1] & 255) + ":" + Integer.toHexString((b[2] & 255) << 8 | b[3] & 255);
        }
        int gap = h.indexOf("::");
        if (gap >= 0 && h.indexOf("::", gap + 1) >= 0) return null;
        String[] left = split(gap < 0 ? h : h.substring(0, gap));
        String[] right = split(gap < 0 ? "" : h.substring(gap + 2));
        if (gap < 0 ? left.length != 8 : left.length + right.length > 7) return null;
        byte[] out = new byte[16];
        for (int i = 0; i < left.length; i++) if (!group(out, i, left[i])) return null;
        for (int i = 0; i < right.length; i++) if (!group(out, 8 - right.length + i, right[i])) return null;
        for (int i = 0; i < 10; i++) if (out[i] != 0) return out;
        return out[10] == -1 && out[11] == -1 ? Arrays.copyOfRange(out, 12, 16) : out;
    }

    private static String[] split(String s) {
        return s.isEmpty() ? new String[0] : s.split(":", -1);
    }

    private static boolean group(byte[] out, int i, String g) {
        if (!GROUP.matcher(g).matches()) return false;
        int v = Integer.parseInt(g, 16);
        out[2 * i] = (byte) (v >> 8);
        out[2 * i + 1] = (byte) v;
        return true;
    }

    private static byte[] ip4(String h) {
        String[] p = h.split("\\.", -1);
        if (p.length != 4) return null;
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) {
            if (!p[i].matches("0|[1-9][0-9]{0,2}") || Integer.parseInt(p[i]) > 255) return null;
            out[i] = (byte) Integer.parseInt(p[i]);
        }
        return out;
    }

    /** The forms old network code accepts: 2130706433, 0x7f000001, 0177.0.0.1 and 127.1. */
    static byte[] loose(String h) {
        String[] parts = h.split("\\.", -1);
        if (parts.length > 4) return null;
        long out = 0;
        for (int i = 0; i < parts.length; i++) {
            String p = parts[i];
            long v;
            try {
                if (p.length() > 12) return null;
                if (p.matches("0x[0-9a-f]+")) v = Long.parseLong(p.substring(2), 16);
                else if (p.matches("0[0-7]+")) v = Long.parseLong(p, 8);
                else if (p.matches("0|[1-9][0-9]*")) v = Long.parseLong(p);
                else return null;
            } catch (NumberFormatException e) {
                return null;
            }
            boolean last = i == parts.length - 1;
            if (v > (last ? (1L << 32 - 8 * i) - 1 : 255)) return null;
            out |= last ? v : v << 24 - 8 * i;
        }
        return new byte[] {(byte) (out >> 24), (byte) (out >> 16), (byte) (out >> 8), (byte) out};
    }

    /** metadata, internal or "" for a public address. */
    static String kind(byte[] b) {
        for (byte[] m : METADATA) if (Arrays.equals(m, b)) return "metadata";
        if (b.length == 16) {
            byte[] in = null;
            if (b[0] == 0 && b[1] == 0x64 && b[2] == -1 && b[3] == (byte) 0x9b) in = Arrays.copyOfRange(b, 12, 16);
            else if (b[0] == 0x20 && b[1] == 2) in = Arrays.copyOfRange(b, 2, 6);
            if (in != null) {
                String c = kind(in);
                if (!c.isEmpty()) return c;
            }
        }
        for (int i = 0; i < NETS.length; i++) if (inside(b, NETS[i], BITS[i])) return "internal";
        return "";
    }

    private static boolean inside(byte[] b, byte[] net, int bits) {
        if (b.length != net.length) return false;
        for (int i = 0; bits > 0; i++, bits -= 8) {
            int mask = bits >= 8 ? 255 : 0xff00 >> bits & 255;
            if ((b[i] & mask) != (net[i] & mask)) return false;
        }
        return true;
    }

    /** The host of an address that names its scheme, with \ read as / as web clients do. */
    static String hostOf(String address) {
        String s = address.substring(address.indexOf(':') + 1).replace('\\', '/');
        s = Text.trimLeft(s, "/");
        int i = Text.indexOfAny(s, "/?#");
        if (i >= 0) s = s.substring(0, i);
        s = s.substring(s.lastIndexOf('@') + 1);
        if (s.startsWith("[")) {
            i = s.indexOf(']');
            if (i > 0) return Text.lower(s.substring(1, i));
        }
        i = s.indexOf(':');
        if (i >= 0) s = s.substring(0, i);
        s = Text.lower(Text.percentDecode(s));
        return s.endsWith(".") ? s.substring(0, s.length() - 1) : s;
    }

    static String hostPort(String u) {
        int i = u.indexOf("://");
        if (i >= 0) u = u.substring(i + 3);
        i = Text.indexOfAny(u, "/?#\\");
        if (i >= 0) u = u.substring(0, i);
        return u.substring(u.lastIndexOf('@') + 1);
    }

    static boolean endsWithAny(String s, List<String> ends) {
        for (String e : ends) if (s.endsWith(e)) return true;
        return false;
    }
}
