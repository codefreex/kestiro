// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.protect;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The request checks every Kestiro library shares. The rules come from sdks/spec/rules.json, and the shared cases
 * in sdks/spec prove that every language gives the same answers.
 */
final class Rules {
    static final String FORMAT = "kestiro-app-rules/1";
    private static final int MAX_CLEAN = 2000;

    /** One value in the forms the rules read. */
    static final class Norm {
        String decoded;
        String lower;
        String sql;
        String compact;
        String path;
        boolean hadNul;

        String form(String name) {
            switch (name) {
                case "sql": return sql;
                case "compact": return compact;
                case "path": return path;
                case "decoded": return decoded;
                default: return lower;
            }
        }
    }

    private static final class RequestRule {
        String id, category, severity, title, check, form;
        Set<String> in, headers;
        List<String> needs;
        List<Pattern> re = new ArrayList<>();
        Pattern also;
        boolean monitorOnly;
    }

    static final class Strict {
        String form;
        Pattern re;
    }

    final long version;
    final int maxValue;
    private final int maxTotal;
    final int maxInputs;
    private final Map<String, String> entities = new HashMap<>();
    private final List<RequestRule> request = new ArrayList<>();
    final Map<String, Hit> calls = new HashMap<>();
    final Map<String, List<String>> lists = new HashMap<>();
    final Map<String, Set<String>> sets = new HashMap<>();
    final Map<String, Pattern> patterns = new HashMap<>();
    final Map<String, Strict> strict = new HashMap<>();
    private Pattern sensitive;

    // Browsers send the same headers with every request. Header values that matched nothing are checked once.
    private final Set<String> clean = Collections.newSetFromMap(new ConcurrentHashMap<>());

    Rules(String text) {
        Map<String, Object> d = Json.map(Json.parse(text));
        if (!FORMAT.equals(d.get("format"))) throw new IllegalArgumentException("read rules: unknown format");
        Map<String, Object> limits = Json.map(d.get("limits"));
        version = Json.num(d.get("version"));
        maxValue = (int) Json.num(limits.get("value"));
        maxTotal = (int) Json.num(limits.get("total"));
        maxInputs = (int) Json.num(limits.get("inputs"));
        if (Json.list(d.get("request")).isEmpty() || Json.list(d.get("calls")).isEmpty() || maxValue <= 0 || maxTotal <= 0) {
            throw new IllegalArgumentException("read rules: the file is not complete");
        }
        for (Map.Entry<String, Object> e : Json.map(d.get("entities")).entrySet()) entities.put(e.getKey(), Json.str(e.getValue()));
        for (Map.Entry<String, Object> e : Json.map(d.get("lists")).entrySet()) {
            lists.put(e.getKey(), Json.strings(e.getValue()));
            sets.put(e.getKey(), new HashSet<>(Json.strings(e.getValue())));
        }
        for (Map.Entry<String, Object> e : Json.map(d.get("patterns")).entrySet()) patterns.put(e.getKey(), Text.pattern(Json.str(e.getValue())));
        for (Map.Entry<String, Object> e : Json.map(d.get("strict")).entrySet()) {
            Map<String, Object> s = Json.map(e.getValue());
            Strict x = new Strict();
            x.form = Json.str(s.get("form"));
            x.re = Text.pattern(Json.str(s.get("re")));
            strict.put(e.getKey(), x);
        }
        for (Object o : Json.list(d.get("calls"))) {
            Map<String, Object> c = Json.map(o);
            calls.put(Json.str(c.get("id")), new Hit(Json.str(c.get("id")), Json.str(c.get("category")), Json.str(c.get("severity")),
                Json.str(c.get("title")), Boolean.TRUE.equals(c.get("monitor_only"))));
        }
        for (Object o : Json.list(d.get("request"))) {
            Map<String, Object> q = Json.map(o);
            RequestRule r = new RequestRule();
            r.id = Json.str(q.get("id"));
            r.category = Json.str(q.get("category"));
            r.severity = Json.str(q.get("severity"));
            r.title = Json.str(q.get("title"));
            r.check = Json.str(q.get("check"));
            r.form = Json.str(q.get("form"));
            r.in = new HashSet<>(Json.strings(q.get("in")));
            r.headers = new HashSet<>(Json.strings(q.get("headers")));
            r.needs = Json.strings(q.get("needs"));
            for (String p : Json.strings(q.get("re"))) r.re.add(Text.pattern(p));
            if (!Json.str(q.get("also")).isEmpty()) r.also = Text.pattern(Json.str(q.get("also")));
            r.monitorOnly = Boolean.TRUE.equals(q.get("monitor_only"));
            if (r.id.equals("traversal.sensitive_file") && !r.re.isEmpty()) sensitive = r.re.get(0);
            request.add(r);
        }
    }

    boolean has(String set, String v) {
        Set<String> s = sets.get(set);
        return s != null && s.contains(v);
    }

    List<String> list(String name) {
        return lists.getOrDefault(name, Collections.emptyList());
    }

    boolean sensitiveFile(String p) {
        return sensitive != null && sensitive.matcher(Text.lower(p)).find();
    }

    private static final Pattern ENTITY = Pattern.compile("&(?:#([0-9]{1,7});?|#[xX]([0-9a-fA-F]{1,6});?|([A-Za-z]{2,8});)");

    private String unescape(String s) {
        if (s.indexOf('&') < 0) return s;
        Matcher m = ENTITY.matcher(s);
        StringBuffer b = new StringBuffer();
        while (m.find()) {
            String to = m.group();
            if (m.group(3) != null) {
                to = entities.getOrDefault(Text.lower(m.group(3)), to);
            } else {
                int v = m.group(1) != null ? Integer.parseInt(m.group(1)) : Integer.parseInt(m.group(2), 16);
                if (v <= 0x10ffff && (v < 0xd800 || v > 0xdfff)) to = new String(Character.toChars(v));
            }
            m.appendReplacement(b, Matcher.quoteReplacement(to));
        }
        return m.appendTail(b).toString();
    }

    Norm normalize(String s) {
        s = Text.clip(s, maxValue);
        String d = s;
        for (int i = 0; i < 3; i++) {
            String next = unescape(Text.foldWide(Text.percentDecode(d)));
            if (next.equals(d)) break;
            d = next;
        }
        Norm n = new Norm();
        if (d.indexOf('\0') >= 0 || s.contains("%00")) {
            n.hadNul = true;
            d = d.replace("\0", "");
        }
        n.decoded = d;
        String low = Text.lower(d);
        n.lower = Text.collapse(low);
        n.sql = n.lower.contains("/*") ? Text.collapse(Text.stripSqlComments(n.lower)) : n.lower;
        n.compact = Text.compact(low);
        n.path = low.replace('\\', '/');
        return n;
    }

    /** Runs the request rules over the inputs. */
    List<Hit> scan(List<Input> inputs) {
        List<Hit> hits = new ArrayList<>();
        int total = 0;
        for (int i = 0; i < inputs.size() && i < maxInputs && total < maxTotal; i++) {
            Input in = inputs.get(i);
            if (in.value.isEmpty() || Text.plain(in.value)) continue;
            total += Math.min(in.value.length(), maxValue);
            String key = null;
            if (in.where.equals("header") && in.value.length() < 512) {
                key = in.name + ":" + in.value;
                if (clean.contains(key)) continue;
            }
            int before = hits.size();
            Norm n = null;
            for (RequestRule q : request) {
                if (in.where.equals("header") ? !q.headers.contains("*") && !q.headers.contains(in.name) : !q.in.contains(in.where)) continue;
                if (n == null) n = normalize(in.value);
                String m = match(q, in, n);
                if (m != null) hits.add(new Hit(q.id, q.category, q.severity, q.title, q.monitorOnly).at(in, m));
            }
            if (key != null && hits.size() == before) {
                if (clean.size() >= MAX_CLEAN) clean.clear();
                clean.add(key);
            }
        }
        return hits;
    }

    private String match(RequestRule q, Input in, Norm n) {
        String text = n.form(q.form);
        if (!q.needs.isEmpty()) {
            // Most values hold none of the text a rule needs, so this short test saves the pattern.
            boolean found = false;
            for (String s : q.needs) found = found || text.contains(s);
            if (!found) return null;
        }
        switch (q.check) {
            case "":
                for (Pattern p : q.re) {
                    Matcher m = p.matcher(text);
                    if (m.find()) return q.also == null || q.also.matcher(text).find() ? m.group() : null;
                }
                return null;
            case "sql_tautology": return tautology(n.sql);
            case "null_byte": return n.hadNul ? "%00" : null;
            case "command_chain": return commandChain(n.decoded);
            case "command_substitution": return substitution(n.decoded);
            case "scanner_agent":
                for (String s : list("scanner_agents")) if (n.lower.contains(s)) return s;
                return null;
            default:
                String kind = address(in.name, n.decoded);
                return !kind.isEmpty() && q.check.equals("address_" + kind) ? Text.clip(n.decoded.trim(), 80) : null;
        }
    }

    private static boolean quoted(String s) {
        return s.charAt(0) == '\'' || s.charAt(0) == '"';
    }

    private static Double number(String s) {
        return s.matches("-?[0-9]+(?:\\.[0-9]+)?") ? Double.valueOf(s) : null;
    }

    private String tautology(String s) {
        Matcher m = patterns.get("sql_comparison").matcher(s);
        for (int i = 0; i < 8 && m.find(); i++) {
            String a = m.group(1), op = m.group(2), b = m.group(3);
            String l = quoted(a) ? a.substring(1, a.length() - 1) : a, x = quoted(b) ? b.substring(1, b.length() - 1) : b;
            boolean ll = quoted(a) || number(a) != null, xl = quoted(b) || number(b) != null;
            if (op.equals("=") || op.equals("like")) {
                if (l.equals(x) && ll == xl) return m.group();
            } else if (op.equals("<>") || op.equals("!=")) {
                if (ll && xl && !l.equals(x)) return m.group();
            } else {
                Double p = number(l), q = number(x);
                if (p != null && q != null && (op.equals(">") && p > q || op.equals("<") && p < q || op.equals(">=") && p >= q || op.equals("<=") && p <= q)) {
                    return m.group();
                }
            }
        }
        return null;
    }

    static String commandWord(String w) {
        int a = 0, b = w.length();
        while (a < b && "\"'".indexOf(w.charAt(a)) >= 0) a++;
        while (b > a && "\"'".indexOf(w.charAt(b - 1)) >= 0) b--;
        w = w.substring(a, b);
        w = w.substring(Math.max(w.lastIndexOf('/'), w.lastIndexOf('\\')) + 1);
        return w.endsWith(".exe") ? w.substring(0, w.length() - 4) : w;
    }

    private static final Pattern IPV4ISH = Pattern.compile("[0-9]{1,3}(?:\\.[0-9]{1,3}){3}(?::[0-9]+)?");
    private static final Pattern FILE_EXT = Pattern.compile("\\.[a-z0-9]{1,5}\\z");
    private static final Pattern DOMAINISH = Pattern.compile("[a-z0-9-]+(?:\\.[a-z0-9-]+)+(?::[0-9]+)?");
    private static final Pattern DIGITS = Pattern.compile("[+-]?[0-9]+");
    private static final String WORD_END = " \t;|&`\n\r)$<>";

    private static String firstWord(String s) {
        int i = Text.indexOfAny(s, WORD_END);
        return i < 0 ? s : s.substring(0, i);
    }

    private boolean looksArgument(String cmd, String arg) {
        if (arg.isEmpty()) return false;
        if ("-/~$\\%><`".indexOf(arg.charAt(0)) >= 0 || arg.contains("/") || IPV4ISH.matcher(arg).matches()) return true;
        return has("number_commands", cmd) && DIGITS.matcher(arg).matches() || has("file_commands", cmd) && FILE_EXT.matcher(arg).find()
            || has("net_commands", cmd) && DOMAINISH.matcher(arg).matches();
    }

    private String commandChain(String decoded) {
        String s = Text.lower(decoded).replace('\r', '\n').replace('\t', ' ');
        for (int i = 0; i < s.length(); i++) {
            if (";|&\n`".indexOf(s.charAt(i)) < 0) continue;
            int j = i + 1;
            while (j < s.length() && "|&;".indexOf(s.charAt(j)) >= 0) j++;
            String rest = Text.trimLeft(s.substring(j), " ");
            if (rest.startsWith("sudo ")) rest = Text.trimLeft(rest.substring(5), " ");
            String w = firstWord(rest), tok = commandWord(w);
            if (tok.isEmpty()) continue;
            String after = rest.substring(w.length());
            if (has("no_arg_commands", tok)) {
                String a = Text.trimLeft(after, " ");
                if (a.isEmpty() || ";|&#`\n)-".indexOf(a.charAt(0)) >= 0) return Text.clip(s.substring(i), 60);
            }
            if (has("arg_commands", tok) && looksArgument(tok, firstWord(Text.trimLeft(after, " \t")))) return Text.clip(s.substring(i), 60);
        }
        return null;
    }

    private String substitution(String decoded) {
        Matcher m = patterns.get("shell_substitution").matcher(Text.lower(decoded));
        for (int i = 0; i < 4 && m.find(); i++) {
            String tok = m.group(1) != null && !m.group(1).isEmpty() ? m.group(1) : m.group(2);
            if (tok == null || tok.isEmpty()) return m.group();
            String t = commandWord(tok);
            if (has("no_arg_commands", t) || has("arg_commands", t) || tok.startsWith("/")) return m.group();
        }
        return null;
    }

    static final Pattern SCHEME = Pattern.compile("^([a-z][a-z0-9+.\\-]{1,15}):");
    private static final Pattern HOSTISH = Pattern.compile("^(?:\\[[0-9a-f:.]+\\]|[a-z0-9.\\-]+)(?::[0-9]{1,5})?(?:[/?#]|\\z)");

    /** Sorts a host name without looking it up: metadata, internal or "". */
    String hostClass(String host) {
        String h = Text.lower(host.trim());
        if (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        if (h.endsWith("]")) h = h.substring(0, h.length() - 1);
        if (h.startsWith("[")) h = h.substring(1);
        int p = h.indexOf('%');
        if (p >= 0) h = h.substring(0, p);
        if (h.isEmpty()) return "";
        if (Net.METADATA_HOSTS.contains(h)) return "metadata";
        for (String n : list("loopback_names")) if (h.equals(n) || h.endsWith("." + n)) return "internal";
        for (String d : list("wildcard_dns")) {
            if (!h.endsWith("." + d)) continue;
            List<String> parts = new ArrayList<>();
            for (String x : h.substring(0, h.length() - d.length() - 1).split("[.-]")) if (!x.isEmpty()) parts.add(x);
            if (parts.size() >= 4) h = String.join(".", parts.subList(parts.size() - 4, parts.size()));
        }
        byte[] a = Net.ip(h);
        if (a == null) a = Net.loose(h);
        if (a != null) return Net.kind(a);
        return Net.endsWithAny(h, list("internal_suffixes")) ? "internal" : "";
    }

    private boolean fetchName(String name) {
        String n = Text.lower(name);
        if (n.endsWith("url") || n.endsWith("uri")) return true;
        for (String f : list("fetch_names")) {
            if (n.equals(f) || n.endsWith("_" + f) || n.endsWith("-" + f) || n.endsWith("." + f) || n.startsWith(f + "_")) return true;
        }
        return false;
    }

    /** Looks for an internal address in a request value: metadata, scheme, internal or "". */
    String address(String name, String decoded) {
        String v = decoded.trim();
        if (v.isEmpty() || v.length() > 4096) return "";
        String lv = Text.lower(v.replace('\\', '/')), host;
        Matcher m = SCHEME.matcher(lv);
        boolean scheme = m.find();
        if (scheme && !has("dangerous_schemes", m.group(1)) && !has("web_schemes", m.group(1))) {
            String rest = lv.substring(m.end());
            if (rest.isEmpty() || rest.charAt(0) < '0' || rest.charAt(0) > '9') return "";
            scheme = false; // host:port, not a scheme
        }
        if (scheme && has("dangerous_schemes", m.group(1))) return "scheme";
        if (scheme) host = Net.hostOf(lv);
        else if (lv.startsWith("//")) host = Net.hostOf("http:" + lv);
        else if (fetchName(name) && HOSTISH.matcher(lv).find() && Text.indexOfAny(lv, ".:[") >= 0) host = Net.hostOf("http://" + lv);
        else return "";
        String c = hostClass(host);
        return c.equals("internal") && has("redirect_names", Text.lower(name)) ? "" : c;
    }
}
