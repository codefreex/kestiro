// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.protect;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Reports whether a request value changed the meaning of a dangerous call. */
final class Calls {
    /** What a check found: a rule, and whether it may only be recorded. */
    private static final class Found {
        final String rule;
        final boolean monitor;

        Found(String rule, boolean monitor) {
            this.rule = rule;
            this.monitor = monitor;
        }
    }

    private static Found found(String rule) {
        return new Found(rule, false);
    }

    private final Rules r;

    Calls(Rules r) {
        this.r = r;
    }

    private static final Pattern BASE64 = Pattern.compile("[A-Za-z0-9+/_-]{8,}={0,2}");

    /** The forms in which an app may use a request value: as sent, trimmed, percent-decoded and from base64. */
    private static List<String> variants(String v) {
        List<String> out = new ArrayList<>(3);
        out.add(v);
        add(out, v.trim());
        if (v.indexOf('%') >= 0) add(out, Text.percentDecode(v));
        if (v.indexOf('+') >= 0) add(out, Text.percentDecode(v.replace('+', ' ')));
        if (BASE64.matcher(v).matches()) {
            String t = v.replace('-', '+').replace('_', '/');
            while (t.endsWith("=")) t = t.substring(0, t.length() - 1);
            try {
                String s = Text.utf8(Base64.getDecoder().decode(t));
                if (s != null && printable(s)) add(out, s);
            } catch (IllegalArgumentException e) {
                // Not base64 after all.
            }
        }
        return out;
    }

    private static void add(List<String> out, String s) {
        if (s.length() >= 2 && !out.contains(s)) out.add(s);
    }

    private static boolean printable(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x20 && c != '\t' && c != '\n' && c != '\r' || c == 0x7f) return false;
        }
        return true;
    }

    /** A hit that may block comes before one that may only be recorded. */
    Hit check(List<Input> inputs, Call c) {
        if (c.kind.equals("deserialize") && badClass(c)) {
            Hit h = r.calls.get("app.deserialize");
            Hit out = new Hit(h.rule, h.category, h.severity, h.title, h.monitorOnly);
            out.sample = Text.clip(c.text, 200);
            return out;
        }
        Hit weak = null;
        for (int i = 0; i < inputs.size() && i < r.maxInputs; i++) {
            Input in = inputs.get(i);
            int n = in.value.length();
            if (n < 2 || n > 1 << 20) continue;
            if (!c.kind.equals("shell") && !c.kind.equals("web") && Text.plain(in.value) && !BASE64.matcher(in.value).matches()) continue;
            for (String v : variants(in.value)) {
                Found f = value(v, c);
                Hit rule = f == null ? null : r.calls.get(f.rule);
                if (rule == null) continue;
                Hit h = new Hit(rule.rule, rule.category, rule.severity, rule.title, f.monitor || rule.monitorOnly).at(in, v);
                if (!h.monitorOnly) return h;
                if (weak == null) weak = h;
            }
        }
        return weak;
    }

    private Found value(String v, Call c) {
        switch (c.kind) {
            case "sql": return sql(v, c.text, c.dialect);
            case "shell": return c.args.isEmpty() ? shell(v, c.text, c.platform) : program(v, c.args);
            case "file": return file(v, c.text);
            case "web": return web(v, c);
            case "deserialize": return data(v, c);
            case "template": return c.text.contains(v) && r.patterns.get("template_code").matcher(v).find() ? found("app.template") : null;
            default: return null;
        }
    }

    // SQL ---------------------------------------------------------------------------------------------------------

    private static final class Token {
        final int start, end;
        final char kind; // s string, q quoted name, w word, n number, c comment, p other

        Token(int start, int end, char kind) {
            this.start = start;
            this.end = end;
            this.kind = kind;
        }
    }

    private static boolean word(char c) {
        return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$' || c == '@' || c >= 0x80;
    }

    /** Where a quoted part ends; past the end when it is not closed. */
    private static int close(String s, int i, char q, boolean escape) {
        int n = s.length(), j = i + 1;
        while (j < n) {
            char c = s.charAt(j);
            if (escape && c == '\\') j += 2;
            else if (c != q) j++;
            else if (j + 1 < n && s.charAt(j + 1) == q) j += 2;
            else return j + 1;
        }
        return n + 1;
    }

    private static List<Token> tokens(String s, String dialect) {
        List<Token> out = new ArrayList<>();
        boolean mysql = dialect.equals("mysql");
        int i = 0, n = s.length();
        while (i < n) {
            char c = s.charAt(i), d = i + 1 < n ? s.charAt(i + 1) : 0;
            if (c == ' ' || c >= '\t' && c <= '\r') {
                i++;
                continue;
            }
            int start = i, j;
            char kind = 'p';
            String tag;
            if (c == '\'') {
                Token p = out.isEmpty() ? null : out.get(out.size() - 1);
                boolean e = p != null && p.kind == 'w' && p.end == i && p.end - p.start == 1 && (s.charAt(i - 1) | 32) == 'e';
                kind = 's';
                i = close(s, i, '\'', mysql || e);
            } else if (c == '"') {
                kind = mysql ? 's' : 'q';
                i = close(s, i, '"', mysql);
            } else if (c == '`') {
                kind = 'q';
                i = close(s, i, '`', false);
            } else if (c == '[' && dialect.equals("mssql")) {
                kind = 'q';
                j = s.indexOf(']', i);
                i = j >= 0 ? j + 1 : n + 1;
            } else if (c == '-' && d == '-' || c == '#' && mysql) {
                kind = 'c';
                j = s.indexOf('\n', i);
                i = j >= 0 ? j : n;
            } else if (c == '/' && d == '*') {
                kind = 'c';
                j = s.indexOf("*/", i + 2);
                i = j >= 0 ? j + 2 : n;
            } else if (c == '$' && dialect.equals("postgres") && (tag = dollarTag(s, i)) != null) {
                kind = 's';
                j = s.indexOf(tag, i + tag.length());
                i = j >= 0 ? j + tag.length() : n + 1;
            } else if (c >= '0' && c <= '9') {
                kind = 'n';
                while (i < n && (word(s.charAt(i)) || s.charAt(i) == '.')) i++;
            } else if (word(c)) {
                kind = 'w';
                while (i < n && word(s.charAt(i))) i++;
            } else {
                i++;
            }
            out.add(new Token(start, i, kind));
        }
        return out;
    }

    private static String dollarTag(String s, int i) {
        for (int j = i + 1; j < s.length() && j < i + 32; j++) {
            char c = s.charAt(j);
            if (c == '$') return s.substring(i, j + 1);
            if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_')) return null;
        }
        return null;
    }

    private static final Set<String> STATEMENTS = new HashSet<>(Arrays.asList("union", "select", "insert", "update", "delete", "drop",
        "alter", "create", "truncate", "exec", "execute", "or", "and", "xor", "into"));

    /** A value inside one string, name or number is data. A value that spans several tokens became part of the statement. */
    private Found sql(String v, String sql, String dialect) {
        String lv = Text.lower(v), ls = Text.lower(sql);
        if (!ls.contains(lv)) return null;
        boolean whole = lv.trim().equals(ls.trim());
        List<Token> toks = tokens(sql, dialect);
        Found weak = null;
        for (int k = 0, from = 0; k < 16; k++) {
            int a = ls.indexOf(lv, from);
            if (a < 0) break;
            from = a + 1;
            int n = span(ls, toks, a, a + lv.length());
            if (n == 2) return new Found("app.sql", whole);
            if (n == 1) weak = new Found("app.sql", true);
        }
        return weak;
    }

    /** Rates a part of a statement: 0 data, 1 unusual, 2 attack. */
    private int span(String s, List<Token> toks, int a, int b) {
        List<Token> in = new ArrayList<>();
        for (Token t : toks) if (t.start < b && t.end > a) in.add(t);
        int n = in.size();
        if (n == 0) return 0;
        if (n == 1) return in.get(0).kind == 'c' && a <= in.get(0).start ? 2 : 0;
        boolean crossing = false, comment = false, semi = false, word = false, statement = false, call = false;
        boolean compare = false, logic = false, value = false;
        int words = 0;
        String left = "", right = "";
        for (int i = 0; i < n; i++) {
            Token t = in.get(i), next = i + 1 < n ? in.get(i + 1) : null;
            String text = s.substring(t.start, Math.min(t.end, s.length()));
            boolean inside = t.start >= a && t.end <= b;
            switch (t.kind) {
                case 's':
                case 'q':
                    if (!inside) crossing = true;
                    else if (t.kind == 's') value = true;
                    break;
                case 'c':
                    if (t.start >= a) comment = true;
                    else crossing = true;
                    break;
                case 'w':
                    words++;
                    if (r.has("sql_words", text)) {
                        word = true;
                        statement = statement || STATEMENTS.contains(text);
                    }
                    if (next != null && s.charAt(next.start) == '(' && next.start < b) call = true;
                    break;
                case 'n':
                    value = true;
                    break;
                default:
                    char c = text.charAt(0);
                    if (c == ';') semi = semi || next != null;
                    else if (c == '=' || c == '<' || c == '>') {
                        compare = true;
                        if (i > 0 && next != null) {
                            Token p = in.get(i - 1);
                            left = s.substring(p.start, Math.min(p.end, s.length()));
                            right = s.substring(next.start, Math.min(next.end, s.length()));
                        }
                    } else if (c == '|' || c == '&') {
                        logic = logic || next != null && next.start == t.start + 1 && s.charAt(next.start) == c;
                    } else if ("+*/%-^!~".indexOf(c) >= 0 && crossing) {
                        compare = true;
                    }
            }
        }
        if (crossing) return comment || semi || word || call || compare || logic ? 2 : 1;
        if (comment || semi || logic) return 2;
        if (word && words == n) return n <= 2 ? 0 : statement ? 2 : 1;
        if (word || compare && (value || !left.isEmpty() && left.equals(right))) return 2;
        return compare || call ? 1 : 0;
    }

    // Shell -------------------------------------------------------------------------------------------------------

    private static final Pattern SAFE = Pattern.compile("[A-Za-z0-9_@%+=:,./]+");
    private static final Pattern ASSIGN = Pattern.compile("^[A-Za-z_][A-Za-z0-9_]*=");
    private static final Pattern NESTED_CMD = Pattern.compile("(?i)(?:^|[\\s\"\\\\/])cmd(?:\\.exe)?\"?\\s+(?:/[a-z:]+\\s+)*/[ck]\\s+\"");
    private static final Pattern NESTED = Pattern.compile("(?:^|[\\s;|&/])(?:ba|da|z|k|a)?sh\\s+-[a-z]*c\\s+(['\"])");

    /** Finds where the value sits in a shell command and whether it could start another command there. */
    private Found shell(String v, String cmd, String platform) {
        if (v.isEmpty() || !cmd.contains(v)) return null;
        int lead = cmd.length() - Text.trimLeft(cmd, " \t\r\n").length();
        boolean first = cmd.startsWith(v, lead);
        if (SAFE.matcher(v).matches()) {
            int e = lead + v.length();
            return first && (cmd.length() == e || " \t\r\n".indexOf(cmd.charAt(e)) >= 0) ? found("app.shell_whole") : null;
        }
        boolean windows = platform.equals("windows");
        Matcher m = (windows ? NESTED_CMD : NESTED).matcher(cmd);
        if (m.find()) {
            // sh -c '...': the quoted part is a command of its own. The outer quotes of cmd /c "..." only hold it together.
            String inner = cmd.substring(m.end());
            int e = inner.lastIndexOf(windows ? '"' : m.group(1).charAt(0));
            if (e >= 0) inner = inner.substring(0, e);
            Found f = shell(v, inner, platform);
            if (windows || f != null && f.rule.equals("app.shell")) return f;
        }
        // state[i] is the quoting before character i: 0 none, 1 in '', 2 in "".
        int n = cmd.length(), q = 0;
        int[] state = new int[n];
        boolean[] escaped = new boolean[n];
        for (int i = 0; i < n; i++) {
            state[i] = q;
            char c = cmd.charAt(i);
            if (windows) {
                if (c == '"') q = 2 - q;
            } else if (q == 1) {
                if (c == '\'') q = 0;
            } else if (c == '\\') {
                if (i + 1 < n) {
                    state[++i] = q;
                    escaped[i] = true;
                }
            } else if (q == 2) {
                if (c == '"') q = 0;
            } else if (c == '\'') q = 1;
            else if (c == '"') q = 2;
        }
        Found weak = null;
        for (int k = 0, from = 0; k < 16; k++) {
            int a = cmd.indexOf(v, from);
            if (a < 0) break;
            from = a + 1;
            boolean crossed = false, bad = false;
            for (int j = a; j < a + v.length() && !bad; j++) {
                if (escaped[j]) continue;
                char c = cmd.charAt(j), d = j + 1 < n ? cmd.charAt(j + 1) : 0;
                boolean sub = !windows && (c == '`' || c == '$' && (d == '(' || d == '{'));
                if (state[j] == 1) crossed = crossed || c == '\'';
                else if (state[j] == 2) {
                    crossed = crossed || c == '"';
                    bad = sub;
                } else if (c == ';' && !windows || c == '|' || c == '&' || c == '\n') bad = startsCommand(cmd.substring(j + 1));
                else bad = c == '<' || c == '>' || sub;
            }
            if (bad) return found("app.shell");
            if (state[a] == 0 && dangerousOption(v)) return found("app.program_option");
            if (crossed) weak = new Found("app.shell", true);
        }
        return weak == null && first ? found("app.shell_whole") : weak;
    }

    /** "a=1&b=2" ends in an assignment, which runs nothing. */
    private static boolean startsCommand(String s) {
        s = Text.trimLeft(s, " \t\r\n;|&");
        if (s.isEmpty()) return false;
        int i = Text.indexOfAny(s, " \t\r\n;|&");
        String w = i < 0 ? s : s.substring(0, i), rest = i < 0 ? "" : Text.trimLeft(s.substring(i), " \t");
        if (ASSIGN.matcher(w).find()) return !rest.isEmpty() && "\r\n;|&".indexOf(rest.charAt(0)) < 0 || Text.indexOfAny(w, "`(") >= 0;
        return true;
    }

    private boolean dangerousOption(String v) {
        for (String w : Text.lower(v).trim().split("\\s+")) {
            if (!w.startsWith("-")) continue;
            for (String o : r.list("dangerous_options")) {
                if (w.equals(o) || w.startsWith(o + "=") || (o.endsWith(".") || o.startsWith("-o")) && w.startsWith(o)) return true;
            }
        }
        return false;
    }

    /** Checks a program started with a list of arguments. */
    private Found program(String v, List<String> args) {
        String prog = Rules.commandWord(Text.lower(args.get(0)));
        if (r.has("shells", prog)) {
            boolean cmd = prog.equals("cmd");
            for (int i = 1; i + 1 < args.size(); i++) {
                String f = Text.lower(args.get(i));
                if (cmd ? f.equals("/c") || f.equals("/k") : f.length() > 1 && f.charAt(0) == '-' && f.charAt(1) != '-' && f.indexOf('c') > 0) {
                    return shell(v, String.join(" ", args.subList(i + 1, args.size())), cmd ? "windows" : "");
                }
            }
        }
        if (v.length() > 1 && args.get(0).trim().equals(v)) return found("app.shell_whole");
        for (String a : args.subList(1, args.size())) {
            if (a.length() > 1 && a.charAt(0) == '-' && a.startsWith(v) && dangerousOption(a)) return found("app.program_option");
        }
        return null;
    }

    // Files -------------------------------------------------------------------------------------------------------

    private static String cleanPath(String p) {
        p = p.replace('\\', '/');
        return Text.lower(Text.clip(p, 7)).equals("file://") ? p.substring(7) : p;
    }

    private Found file(String v, String path) {
        String vn = cleanPath(v), pn = cleanPath(path);
        if (vn.length() < 2 || pn.isEmpty()) return null;
        if (vn.indexOf('\0') >= 0 && pn.contains(vn)) return found("app.file");
        // tail is what is left of the value after its .. steps; out says that they left the starting folder.
        List<String> stack = new ArrayList<>();
        boolean out = false;
        for (String s : vn.split("/", -1)) {
            if (s.equals("..")) {
                if (stack.isEmpty()) out = true;
                else stack.remove(stack.size() - 1);
            } else if (!s.isEmpty() && !s.equals(".")) stack.add(s);
        }
        String tail = String.join("/", stack);
        if (out && (pn.contains(vn) || !tail.isEmpty() && ends(pn, tail))) return found("app.file");
        String rel = Text.trimLeft(vn, "/");
        return !rel.isEmpty() && ends(pn, rel) && r.sensitiveFile("/" + rel) ? found("app.file_sensitive") : null;
    }

    private static boolean ends(String p, String tail) {
        return p.equals(tail) || p.endsWith("/" + tail);
    }

    // Outgoing web requests ---------------------------------------------------------------------------------------

    private Found web(String v, Call c) {
        String u = Text.lower(c.text).trim(), lv = Text.lower(v).trim();
        if (lv.length() < 2) return null;
        // A name looked up in a directory (JNDI) is fetched and run, wherever in the value it stands.
        if (c.format.equals("jndi")) return u.length() > 8 && lv.contains(u) ? found("app.web_scheme") : null;
        Matcher m = Rules.SCHEME.matcher(u);
        if (m.find() && r.has("dangerous_schemes", m.group(1))) return lv.startsWith(m.group()) ? found("app.web_scheme") : null;
        String host = Net.hostOf(u);
        if (host.isEmpty()) return null;
        for (String a : c.allowHosts) if (Text.lower(a).equals(host) || Text.lower(a).equals(Net.hostPort(u))) return null;
        String kind = r.hostClass(host);
        for (String ip : c.resolved) {
            byte[] b = kind.isEmpty() ? Net.ip(ip) : null;
            if (b != null) kind = Net.kind(b);
        }
        return !kind.isEmpty() && hostFrom(lv, host) ? found("app.web") : null;
    }

    private static boolean hostChar(char c) {
        return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_';
    }

    /** Reports whether the value chose the host: it holds the host as a whole name, or an address that means the same one. */
    static boolean hostFrom(String v, String host) {
        for (int a = v.indexOf(host); a >= 0; a = v.indexOf(host, a + 1)) {
            int b = a + host.length();
            if ((a == 0 || !hostChar(v.charAt(a - 1))) && (b == v.length() || !hostChar(v.charAt(b)))) return true;
        }
        byte[] want = address(host);
        if (want == null) return false;
        int i = v.indexOf("//");
        byte[] got = address(Net.hostOf(i >= 0 ? v.substring(i) : "http://" + v));
        return got != null && Arrays.equals(got, want);
    }

    private static byte[] address(String h) {
        byte[] b = Net.ip(h);
        return b != null ? b : Net.loose(h);
    }

    // Deserialising -----------------------------------------------------------------------------------------------

    private boolean badClass(Call c) {
        switch (c.format) {
            case "java": return listed(c.text, "java_classes", ".", 0);
            case "pickle": return listed(c.text, "pickle_globals", ".*", 1);
            case "ruby": return listed(c.text, "ruby_classes", "::", 0);
            case "dotnet": return dotnetType(c.text);
            default: return false;
        }
    }

    private boolean listed(String name, String list, String end, int cut) {
        for (String g : r.list(list)) if (name.equals(g) || g.endsWith(end) && name.startsWith(g.substring(0, g.length() - cut))) return true;
        return false;
    }

    private boolean dotnetType(String name) {
        String n = Text.lower(name.trim());
        for (String g : r.list("dotnet_types")) if (n.startsWith(g)) return true;
        return false;
    }

    private Found data(String v, Call c) {
        if (v.length() < 4 || !c.text.contains(v) && !v.contains(c.text)) return null;
        boolean hit = false;
        switch (c.format) {
            case "php": hit = r.patterns.get("php_object").matcher(c.text).find(); break;
            case "yaml": hit = r.patterns.get("yaml_object").matcher(Text.lower(c.text)).find(); break;
            case "node": hit = r.patterns.get("node_function").matcher(c.text).find(); break;
            case "json":
                Matcher m = r.patterns.get("json_type").matcher(c.text);
                for (int i = 0; i < 50 && !hit && m.find(); i++) hit = dotnetType(m.group(1));
                break;
            default:
        }
        return hit ? found("app.deserialize") : null;
    }
}
