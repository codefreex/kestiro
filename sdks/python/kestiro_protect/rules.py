# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""The checks every Kestiro library shares.

The rules come from sdks/spec/rules.json, and the shared cases in sdks/spec
prove that every language gives the same answers.
"""

import base64
import binascii
import ipaddress
import re
from collections import namedtuple
from urllib.parse import unquote

FORMAT = "kestiro-app-rules/1"

Input = namedtuple("Input", "where name value")


class Hit:
    __slots__ = ("rule", "category", "severity", "title", "call", "where", "name", "sample", "monitor_only", "temp_rule")

    def __init__(self, rule, category, severity, title, where="", name="", sample="", call="", monitor_only=False, temp_rule=""):
        self.rule, self.category, self.severity, self.title = rule, category, severity, title
        self.where, self.name, self.sample, self.call = where, name, sample[:200], call
        self.monitor_only, self.temp_rule = monitor_only, temp_rule


_UPPER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def lower(s):
    """Lower case for A to Z only, so every language agrees."""
    return s.translate(_UPPER)


def _re(p):
    return re.compile(p, re.ASCII)


_plain = _re(r"[A-Za-z0-9_-]*")
_percent = re.compile(rb"%(?:[uU]([0-9a-fA-F]{4})|([0-9a-fA-F]{2}))")


def percent_decode(s):
    if "%" not in s:
        return s

    def one(m):
        if m.group(1):
            return chr(int(m.group(1), 16)).encode("utf-8", "replace")
        return bytes((int(m.group(2), 16),))

    b = _percent.sub(one, s.encode("utf-8", "replace"))
    # Old path decoders accepted these long forms of . / and \.
    for long, short in ((b"\xc0\xae", b"."), (b"\xe0\x80\xae", b"."), (b"\xc0\xaf", b"/"), (b"\xe0\x80\xaf", b"/"), (b"\xc1\x9c", b"\\")):
        b = b.replace(long, short)
    return b.decode("utf-8", "replace")


_WIDE = str.maketrans({"\uff0e": ".", "\uff0f": "/", "\uff3c": "\\", "\u2215": "/", "\u2216": "\\"})
# str.translate is many times faster than a pattern on long text.
_space = dict.fromkeys([9, 10, 11, 12, 13, 0xa0], " ")
_compact = dict.fromkeys([*range(33), 0x7f, 0xa0])
_entity = re.compile(r"&(?:#([0-9]{1,7});?|#[xX]([0-9a-fA-F]{1,6});?|([A-Za-z]{2,8});)")


def _collapse(s):
    return " ".join([w for w in s.translate(_space).split(" ") if w])


def _strip_sql_comments(s):
    out = []
    while True:
        head, found, rest = s.partition("/*")
        out.append(head)
        if not found:
            return "".join(out)
        out.append(" ")
        body, _, s = rest.partition("*/")
        if body.startswith("!"):
            # MySQL runs /*!50000 select */.
            out.append(body[1:].lstrip("0123456789") + " ")


class Norm:
    """One value in the forms the rules read."""

    __slots__ = ("decoded", "lower", "sql", "compact", "path", "had_nul", "address")


_METADATA_HOSTS = {"metadata", "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal"}
_METADATA = {ipaddress.ip_address(a) for a in ("169.254.169.254", "169.254.170.2", "169.254.170.23", "100.100.100.200", "fd00:ec2::254", "fd00:ec2::23")}
_INTERNAL = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "198.18.0.0/15", "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8",
    "192.0.0.0/24", "224.0.0.0/3", "::1/128", "::/128", "fc00::/7", "fe80::/10", "ff00::/8")]
_loose = _re(r"0x[0-9a-f]+|0[0-7]+|0|[1-9][0-9]*")


def _strict_ip(h):
    if h.count(".") == 3 and ":" not in h and any(len(p) > 1 and p[0] == "0" for p in h.split(".")):
        return None
    try:
        a = ipaddress.ip_address(h.partition("%")[0])
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped:
        return a.ipv4_mapped
    return a


def _loose_ipv4(h):
    """Reads the forms inet_aton accepts: 2130706433, 0x7f000001, 127.1."""
    parts = h.split(".")
    if len(parts) > 4:
        return None
    out = 0
    for i, p in enumerate(parts):
        if not _loose.fullmatch(p):
            return None
        v = int(p, 16) if p.startswith("0x") else int(p, 8) if len(p) > 1 and p[0] == "0" else int(p)
        last = i == len(parts) - 1
        if v > ((1 << (32 - 8 * i)) - 1 if last else 255):
            return None
        out |= v if last else v << (24 - 8 * i)
    return ipaddress.IPv4Address(out)


def _parse_ip(h):
    return _strict_ip(h) or _loose_ipv4(h)


def address_class(a):
    if a in _METADATA:
        return "metadata"
    if a.version == 6:
        b = a.packed
        v4 = b[12:16] if b[:4] == b"\x00\x64\xff\x9b" else b[2:6] if b[:2] == b"\x20\x02" else None
        if v4:
            c = address_class(ipaddress.IPv4Address(v4))
            if c:
                return c
    return "internal" if any(a.version == n.version and a in n for n in _INTERNAL) else ""


_scheme = _re(r"([a-z][a-z0-9+.\-]{1,15}):")
_hostish = _re(r"(?:\[[0-9a-f:.]+\]|[a-z0-9.\-]+)(?::[0-9]{1,5})?(?:[/?#]|$)")
_split_host = re.compile(r"[/?#]")


def host_of(address):
    """The host of an address that names its scheme."""
    s = address.partition(":")[2] if ":" in address else address
    s = _split_host.split(s.replace("\\", "/").lstrip("/"), maxsplit=1)[0]
    s = s.rpartition("@")[2]
    if s.startswith("[") and s.find("]") > 0:
        return lower(s[1:s.find("]")])
    s = lower(unquote(s.partition(":")[0]))
    return s[:-1] if s.endswith(".") else s


def _host_port(u):
    u = u.partition("://")[2] if "://" in u else u
    return re.split(r"[/?#\\]", u, maxsplit=1)[0].rpartition("@")[2]


_ipv4ish = _re(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?::[0-9]+)?")
_file_ext = _re(r"\.[a-z0-9]{1,5}\Z")
_domainish = _re(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::[0-9]+)?")
_digits = _re(r"[+-]?[0-9]+")
_number = _re(r"[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:e[+-]?[0-9]+)?")
_word_end = re.compile("[ \t;|&`\n\r)$<>]")


def _command_word(w):
    w = w.strip("\"'")
    w = w[max(w.rfind("/"), w.rfind("\\")) + 1:]
    return w[:-4] if w.endswith(".exe") else w


def _split_word(s):
    s = s.lstrip(" \t")
    m = _word_end.search(s)
    return (s[:m.start()], s[m.start():]) if m else (s, "")


_base64 = _re(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_control = re.compile("[\0-\x08\x0b\x0c\x0e-\x1f\x7f]")


def variants(v):
    """The forms in which an app may use a request value."""
    out = [v]

    def add(s):
        if len(s) >= 2 and s not in out:
            out.append(s)

    add(v.strip())
    if "%" in v:
        add(percent_decode(v))
    if "+" in v:
        add(percent_decode(v.replace("+", " ")))
    if _base64.fullmatch(v):
        t = v.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            s = base64.b64decode(t + "=" * (-len(t) % 4), validate=True).decode("utf-8")
            if not _control.search(s):
                add(s)
        except (binascii.Error, ValueError):
            pass
    return out


_word_char = re.compile("[a-zA-Z0-9_$@\u0080-\U0010ffff]+")
_num_char = re.compile("[a-zA-Z0-9_$@.\u0080-\U0010ffff]+")
_dollar = re.compile(r"\$[A-Za-z_]{0,30}\$")


def sql_tokens(s, dialect):
    """(start, end, kind) of each token. An end past the text: not closed."""
    out = []
    mysql = dialect == "mysql"
    n = len(s)
    i = 0

    def quoted(i, q, escape):
        j = i + 1
        while j < n:
            c = s[j]
            if escape and c == "\\":
                j += 2
            elif c == q:
                if s[j + 1:j + 2] != q:
                    return j + 1
                j += 2
            else:
                j += 1
        return n + 1

    def until(mark, start, extra, missing):
        j = s.find(mark, start)
        return missing if j < 0 else j + extra

    while i < n:
        c = s[i]
        if c == " " or "\t" <= c <= "\r":
            i += 1
            continue
        start, kind, two = i, "p", s[i:i + 2]
        if c == "'":
            esc = mysql or (out and out[-1][2] == "w" and out[-1][1] == i and out[-1][1] - out[-1][0] == 1 and s[i - 1] in "eE")
            kind, i = "s", quoted(i, "'", esc)
        elif c == '"':
            kind, i = "s" if mysql else "q", quoted(i, '"', mysql)
        elif c == "`":
            kind, i = "q", quoted(i, "`", False)
        elif c == "[" and dialect == "mssql":
            kind, i = "q", until("]", i, 1, n + 1)
        elif two == "--" or c == "#" and mysql:
            kind, i = "c", until("\n", i, 0, n)
        elif two == "/*":
            kind, i = "c", until("*/", i + 2, 2, n)
        elif c == "$" and dialect == "postgres" and _dollar.match(s, i):
            tag = _dollar.match(s, i).group()
            kind, i = "s", until(tag, i + len(tag), len(tag), n + 1)
        elif "0" <= c <= "9":
            kind, i = "n", _num_char.match(s, i).end()
        elif _word_char.match(c):
            kind, i = "w", _word_char.match(s, i).end()
        else:
            i += 1
        out.append((start, i, kind))
    return out


_STATEMENT = frozenset("union select insert update delete drop alter create truncate exec execute or and xor into".split())


def climb(p):
    """What remains of a path, and whether .. left the starting folder."""
    stack, out = [], False
    for s in p.split("/"):
        if s in ("", "."):
            continue
        if s == "..":
            if stack:
                stack.pop()
            else:
                out = True
        else:
            stack.append(s)
    return "/".join(stack), out


_safe_shell = _re(r"[A-Za-z0-9_@%+=:,./]+")
_assignment = _re(r"[A-Za-z_][A-Za-z0-9_]*=")
_nested_cmd = re.compile(r'(?:^|[\s"\\/])cmd(?:\.exe)?"?\s+(?:/[a-z:]+\s+)*/[ck]\s+"', re.ASCII | re.I)
_nested = _re(r"(?:^|[\s;|&/])(?:ba|da|z|k|a)?sh\s+-[a-z]*c\s+(['\"])")


def _starts_command(s):
    """"a=1&b=2" ends in an assignment, which runs nothing."""
    s = s.lstrip(" \t\r\n;|&")
    if not s:
        return False
    m = re.search("[ \t\r\n;|&]", s)
    w, rest = (s[:m.start()], s[m.start():].lstrip(" \t")) if m else (s, "")
    if _assignment.match(w):
        return bool(rest) and rest[0] not in "\r\n;|&" or "`" in w or "(" in w
    return True


_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-._")


def host_from(v, host):
    """Whether the value chose the host: as a whole name, or an address that
    means the same one."""
    if not host:
        return False
    a = v.find(host)
    while a >= 0:
        b = a + len(host)
        if (a == 0 or v[a - 1] not in _HOST_CHARS) and (b == len(v) or v[b] not in _HOST_CHARS):
            return True
        a = v.find(host, a + 1)
    want = _parse_ip(host.strip("[]"))
    if want is None:
        return False
    i = v.find("//")
    return _parse_ip(host_of(v[i:] if i >= 0 else "http://" + v).strip("[]")) == want


class _Request:
    __slots__ = ("id", "category", "severity", "title", "where", "headers", "check", "form", "patterns", "needs", "also", "monitor_only")

    def __init__(self, d):
        self.id, self.category, self.severity, self.title = d["id"], d["category"], d["severity"], d["title"]
        self.where, self.headers = frozenset(d.get("in") or ()), frozenset(d.get("headers") or ())
        self.check, self.form, self.needs = d.get("check"), d.get("form", "lower"), d.get("needs")
        self.patterns = [_re(p) for p in d.get("re") or ()]
        self.also = _re(d["also"]) if d.get("also") else None
        self.monitor_only = bool(d.get("monitor_only"))


class Rules:
    def __init__(self, doc):
        if doc.get("format") != FORMAT:
            raise ValueError("read rules: unknown format")
        limits = doc.get("limits") or {}
        if not doc.get("request") or not doc.get("calls") or not limits.get("value") or not limits.get("total"):
            raise ValueError("read rules: the file is not complete")
        self.version = doc["version"]
        self.max_value, self.max_total, self.max_inputs = limits["value"], limits["total"], limits["inputs"]
        self.entities = doc["entities"]
        self.request = [_Request(q) for q in doc["request"]]
        self.calls = {c["id"]: c for c in doc["calls"]}
        self.lists = doc["lists"]
        self.sets = {k: frozenset(v) for k, v in doc["lists"].items()}
        self.pat = {k: _re(p) for k, p in doc["patterns"].items()}
        self.strict = {k: (s["form"], _re(s["re"])) for k, s in doc["strict"].items()}
        self.sensitive = next((q.patterns[0] for q in self.request if q.id == "traversal.sensitive_file"), None)
        # Browsers send the same headers with every request. Header values
        # that matched nothing are remembered, so they are checked once.
        self.clean = set()
        self.checks = {
            "sql_tautology": lambda x, n: self._tautology(n.sql),
            "null_byte": lambda x, n: "%00" if n.had_nul else None,
            "command_chain": lambda x, n: self._chain(n.decoded),
            "command_substitution": lambda x, n: self._substitution(n.decoded),
            "scanner_agent": lambda x, n: next((s for s in self.lists["scanner_agents"] if s in n.lower), None),
            "address_metadata": lambda x, n: self._address(x, n, "metadata"),
            "address_scheme": lambda x, n: self._address(x, n, "scheme"),
            "address_internal": lambda x, n: self._address(x, n, "internal"),
        }

    # -------------------------------------------------------------- requests

    def normalize(self, s):
        s = s[:self.max_value]
        d = s
        for _ in range(3):
            after = percent_decode(d).translate(_WIDE)
            if "&" in after:
                after = _entity.sub(self._unescape, after)
            if after == d:
                break
            d = after
        n = Norm()
        n.had_nul = "\0" in d or "%00" in s
        if n.had_nul:
            d = d.replace("\0", "")
        low = lower(d)
        n.decoded, n.lower, n.compact, n.path, n.address = d, _collapse(low), low.translate(_compact), low.replace("\\", "/"), None
        n.sql = _collapse(_strip_sql_comments(n.lower)) if "/*" in n.lower else n.lower
        return n

    def _unescape(self, m):
        if m.group(3):
            return self.entities.get(lower(m.group(3)), m.group())
        v = int(m.group(1)) if m.group(1) else int(m.group(2), 16)
        return m.group() if v > 0x10FFFF or 0xD800 <= v <= 0xDFFF else chr(v)

    def scan_request(self, inputs):
        hits = []
        total = 0
        for x in inputs[:self.max_inputs]:
            if total >= self.max_total:
                break
            if not x.value or _plain.fullmatch(x.value):
                continue
            total += min(len(x.value), self.max_value)
            header = x.where == "header"
            key = (x.name, x.value) if header and len(x.value) < 512 else None
            if key in self.clean:
                continue
            before = len(hits)
            n = None
            for q in self.request:
                if not ("*" in q.headers or x.name in q.headers) if header else x.where not in q.where:
                    continue
                if n is None:
                    n = self.normalize(x.value)
                m = self._match(q, x, n)
                if m is not None:
                    hits.append(Hit(q.id, q.category, q.severity, q.title, x.where, x.name, m, monitor_only=q.monitor_only))
            if key and len(hits) == before:
                if len(self.clean) >= 2000:
                    self.clean = set()
                self.clean.add(key)
        return hits

    def _match(self, q, x, n):
        text = getattr(n, q.form)
        if q.needs:
            # Most values hold none of the text a rule needs, so this short
            # test saves the pattern.
            for s in q.needs:
                if s in text:
                    break
            else:
                return None
        if q.check:
            check = self.checks.get(q.check)
            return check(x, n) if check else None
        for p in q.patterns:
            m = p.search(text)
            if m and m.group():
                return m.group() if q.also is None or q.also.search(text) else None
        return None

    def _tautology(self, s):
        for i, m in enumerate(self.pat["sql_comparison"].finditer(s)):
            if i == 8:
                break
            a, op, b = m.groups()
            lit_a, lit_b = a[0] in "'\"" or bool(_number.fullmatch(a)), b[0] in "'\"" or bool(_number.fullmatch(b))
            left = a[1:-1] if len(a) > 1 and a[0] in "'\"" else a
            right = b[1:-1] if len(b) > 1 and b[0] in "'\"" else b
            if op in ("=", "like"):
                if left == right and lit_a == lit_b:
                    return m.group()
            elif op in ("<>", "!="):
                if lit_a and lit_b and left != right:
                    return m.group()
            elif _number.fullmatch(left) and _number.fullmatch(right):
                x, y = float(left), float(right)
                if op == ">" and x > y or op == "<" and x < y or op == ">=" and x >= y or op == "<=" and x <= y:
                    return m.group()
        return None

    def _looks_argument(self, cmd, arg):
        if not arg:
            return False
        if arg[0] in "-/~$\\%><`" or "/" in arg or _ipv4ish.fullmatch(arg):
            return True
        return bool(cmd in self.sets["number_commands"] and _digits.fullmatch(arg) or cmd in self.sets["file_commands"] and _file_ext.search(arg)
                    or cmd in self.sets["net_commands"] and _domainish.fullmatch(arg))

    def _chain(self, decoded):
        s = lower(decoded).replace("\r", "\n").replace("\t", " ")
        for m in re.finditer("[;|&\n`]", s):
            i = m.start()
            rest = s[i + 1:].lstrip("|&;").lstrip(" ")
            if rest.startswith("sudo "):
                rest = rest[5:].lstrip(" ")
            w, after = _split_word(rest)
            tok = _command_word(w)
            if not tok:
                continue
            if tok in self.sets["no_arg_commands"]:
                a = after.lstrip(" ")
                if not a or a[0] in ";|&#`\n)-":
                    return s[i:i + 60]
            if tok in self.sets["arg_commands"] and self._looks_argument(tok, _split_word(after)[0]):
                return s[i:i + 60]
        return None

    def _substitution(self, decoded):
        for i, m in enumerate(self.pat["shell_substitution"].finditer(lower(decoded))):
            if i == 4:
                break
            tok = m.group(1) or m.group(2)
            if not tok:
                return m.group()
            t = _command_word(tok)
            if t in self.sets["no_arg_commands"] or t in self.sets["arg_commands"] or tok[0] == "/":
                return m.group()
        return None

    # ------------------------------------------------------------- addresses

    def _address(self, x, n, kind):
        if n.address is None:
            n.address = self.address_in(x.name, n.decoded)
        return n.address[1] if n.address[0] == kind else None

    def host_class(self, host):
        h = lower(host.strip())
        h = h[:-1] if h.endswith(".") else h
        h = h[1:] if h.startswith("[") else h
        h = (h[:-1] if h.endswith("]") else h).partition("%")[0]
        if not h:
            return ""
        if h in _METADATA_HOSTS:
            return "metadata"
        for name in self.lists["loopback_names"]:
            if h == name or h.endswith("." + name):
                return "internal"
        for d in self.lists["wildcard_dns"]:
            if h.endswith("." + d):
                p = [x for x in re.split("[.-]", h[:-len(d) - 1]) if x]
                if len(p) >= 4:
                    h = ".".join(p[-4:])
        a = _parse_ip(h)
        if a is not None:
            return address_class(a)
        return "internal" if h.endswith(tuple(self.lists["internal_suffixes"])) else ""

    def _fetch_name(self, name):
        n = lower(name)
        if n.endswith(("url", "uri")):
            return True
        return any(n == f or n.endswith(("_" + f, "-" + f, "." + f)) or n.startswith(f + "_") for f in self.lists["fetch_names"])

    def address_in(self, name, decoded):
        """Looks for an internal address in a request value."""
        none = ("", "")
        v = decoded.strip()
        if not v or len(v) > 4096:
            return none
        lv = lower(v.replace("\\", "/"))
        m = _scheme.match(lv)
        if m and m.group(1) not in self.sets["dangerous_schemes"] and m.group(1) not in self.sets["web_schemes"]:
            if not "0" <= lv[m.end():m.end() + 1] <= "9":
                return none
            m = None  # host:port, not a scheme
        if m and m.group(1) in self.sets["dangerous_schemes"]:
            return "scheme", v[:80]
        if m:
            host = host_of(lv)
        elif lv.startswith("//"):
            host = host_of("http:" + lv)
        elif self._fetch_name(name) and _hostish.match(lv) and ("." in lv or ":" in lv or "[" in lv):
            host = host_of("http://" + lv)
        else:
            return none
        c = self.host_class(host)
        if c == "metadata" or c == "internal" and lower(name) not in self.sets["redirect_names"]:
            return c, v[:80]
        return none

    # ------------------------------------------------------- dangerous calls

    def _hit(self, rule, call, x, sample, monitor=False):
        c = self.calls.get(rule)
        if c is None:
            return None
        return Hit(c["id"], c["category"], c["severity"], c["title"], x.where, x.name, sample, call, bool(monitor or c.get("monitor_only")))

    def check_call(self, inputs, kind, text="", args=None, dialect="", platform="", format="", resolved=(), allow_hosts=()):
        """Reports whether a request value changed the meaning of a dangerous
        call. Returns None or a Hit."""
        if kind == "deserialize" and self._bad_class(format, text):
            return self._hit("app.deserialize", kind, Input("", "", ""), text)
        if kind == "sql":
            low, tokens = lower(text), []

            def check(v):
                return self._sql(v, text, low, dialect, tokens)
        elif kind == "shell":
            def check(v):
                return self._program(v, args) if args else self._shell(v, text, platform)
        elif kind == "file":
            def check(v):
                return self._file(v, text)
        elif kind == "web":
            def check(v):
                return self._web(v, text, resolved, allow_hosts)
        elif kind == "deserialize":
            def check(v):
                return self._data(v, text, format)
        elif kind == "template":
            def check(v):
                return ("app.template", False) if v in text and self.pat["template_code"].search(v) else None
        else:
            return None
        weak = None
        for x in inputs[:self.max_inputs]:
            s = x.value
            if not s or len(s) < 2 or len(s) > 1 << 20:
                continue
            if kind not in ("shell", "web") and _plain.fullmatch(s) and not _base64.fullmatch(s):
                continue
            for v in variants(s):
                f = check(v)
                h = f and self._hit(f[0], kind, x, v, f[1])
                if not h:
                    continue
                if not h.monitor_only:
                    return h
                weak = weak or h
        return weak

    def _sql(self, v, sql, ls, dialect, tokens):
        """A value inside one string, name or number is data. A value that
        spans several tokens became part of the statement."""
        lv = lower(v)
        a = ls.find(lv)
        if a < 0:
            return None
        if not tokens:
            tokens.extend(sql_tokens(sql, dialect))
        weak = None
        for _ in range(16):
            if a < 0:
                break
            r = self._span(ls, tokens, a, a + len(lv))
            if r == 2:
                return "app.sql", lv.strip() == ls.strip()
            if r == 1:
                weak = "app.sql", True
            a = ls.find(lv, a + 1)
        return weak

    def _span(self, s, tokens, a, b):
        """Rates a part of a statement: 0 data, 1 unusual, 2 attack."""
        t = [x for x in tokens if x[0] < b and x[1] > a]
        if not t:
            return 0
        if len(t) == 1:
            return 2 if t[0][2] == "c" and a <= t[0][0] else 0
        crossing = comment = semi = word = statement = call = compare = logic = value = False
        words = 0
        left = right = None
        for i, (start, end, kind) in enumerate(t):
            after = t[i + 1] if i + 1 < len(t) else None
            if kind in "sq":
                if start < a or end > b:
                    crossing = True
                elif kind == "s":
                    value = True
            elif kind == "c":
                if start >= a:
                    comment = True
                else:
                    crossing = True
            elif kind == "n":
                value = True
            elif kind == "w":
                words += 1
                w = s[start:end]
                if w in self.sets["sql_words"]:
                    word = True
                    statement = statement or w in _STATEMENT
                if after and s[after[0]] == "(" and after[0] < b:
                    call = True
            else:
                c = s[start:end]
                if c == ";":
                    semi = semi or after is not None
                elif c in "=<>":
                    compare = True
                    if i > 0 and after:
                        left, right = s[t[i - 1][0]:t[i - 1][1]], s[after[0]:after[1]]
                elif c in "|&":
                    if after and after[0] == start + 1 and s[after[0]] == c:
                        logic = True
                elif c in "+*/%-^!~" and crossing:
                    compare = True
        if crossing:
            return 2 if comment or semi or word or call or compare or logic else 1
        if comment or semi or logic:
            return 2
        if word and words == len(t):
            return 0 if len(t) <= 2 else 2 if statement else 1
        if word:
            return 2
        if compare and (value or left and left == right):
            return 2
        return 1 if compare or call else 0

    def _dangerous_option(self, v):
        for w in lower(v).split():
            if w[0] != "-":
                continue
            for o in self.lists["dangerous_options"]:
                if w == o or w.startswith(o + "=") or (o.endswith(".") or o.startswith("-o")) and w.startswith(o):
                    return True
        return False

    def _shell(self, v, cmd, platform=""):
        """Finds where the value sits in a shell command and whether it could
        start another command there."""
        if not v or v not in cmd:
            return None
        lead = len(cmd) - len(cmd.lstrip(" \t\r\n"))
        first = cmd.startswith(v, lead)
        if _safe_shell.fullmatch(v):
            after = cmd[lead + len(v):lead + len(v) + 1]
            return ("app.shell_whole", False) if first and (not after or after in " \t\r\n") else None
        windows = platform in ("windows", "win32")
        outer = _nested_cmd.search(cmd) if windows else None
        if outer:
            # cmd /c "...": the outer quotes only hold the command together.
            inner = cmd[outer.end():]
            end = inner.rfind('"')
            return self._shell(v, inner[:end] if end >= 0 else inner, platform)
        nested = None if windows else _nested.search(cmd)
        if nested:
            # sh -c '...': the quoted part is a command of its own.
            inner = cmd[nested.end():]
            end = inner.rfind(nested.group(1))
            f = self._shell(v, inner[:end] if end >= 0 else inner, platform)
            if f and f[0] == "app.shell":
                return f
        # state[i] is the quoting before character i: 0 none, 1 in '', 2 in "",
        # 3 behind a backslash.
        state = bytearray(len(cmd))
        q = i = 0
        while i < len(cmd):
            state[i] = q
            c = cmd[i]
            if windows:
                if c == '"':
                    q = 2 - q
            elif q == 1:
                if c == "'":
                    q = 0
            elif c == "\\":
                if i + 1 < len(cmd):
                    i += 1
                    state[i] = 3
            elif q == 2:
                if c == '"':
                    q = 0
            elif c == "'":
                q = 1
            elif c == '"':
                q = 2
            i += 1
        weak = None
        a = cmd.find(v)
        for _ in range(16):
            if a < 0:
                break
            crossed = bad = False
            for j in range(a, a + len(v)):
                c, st = cmd[j], state[j]
                if st == 3:
                    continue
                sub = not windows and (c == "`" or c == "$" and cmd[j + 1:j + 2] in ("(", "{"))
                if st == 1:
                    crossed = crossed or c == "'"
                elif st == 2:
                    crossed = crossed or c == '"'
                    bad = sub
                elif c == ";" and not windows or c in "|&\n":
                    bad = _starts_command(cmd[j + 1:])
                else:
                    bad = c in "<>" or sub
                if bad:
                    return "app.shell", False
            if state[a] == 0 and self._dangerous_option(v):
                return "app.program_option", False
            if crossed:
                weak = "app.shell", True
            a = cmd.find(v, a + 1)
        return weak or (("app.shell_whole", False) if first else None)

    def _program(self, v, args):
        """Checks a program started with a list of arguments."""
        prog = _command_word(lower(args[0]))
        if prog in self.sets["shells"]:
            for i in range(1, len(args) - 1):
                f = lower(args[i])
                if f in ("/c", "/k") if prog == "cmd" else len(f) > 1 and f[0] == "-" and f[1] != "-" and "c" in f:
                    return self._shell(v, " ".join(args[i + 1:]), "windows" if prog == "cmd" else "")
        if len(v) > 1 and args[0].strip() == v:
            return "app.shell_whole", False
        for a in args[1:]:
            if len(a) > 1 and a[0] == "-" and a.startswith(v) and self._dangerous_option(a):
                return "app.program_option", False
        return None

    def _file(self, v, path):
        vn, pn = v.replace("\\", "/"), path.replace("\\", "/")
        vn = vn[7:] if lower(vn[:7]) == "file://" else vn
        pn = pn[7:] if lower(pn[:7]) == "file://" else pn
        if len(vn) < 2 or not pn:
            return None
        if "\0" in vn and vn in pn:
            return "app.file", False
        if ".." in vn:
            tail, out = climb(vn)
            if out and (vn in pn or tail and (pn == tail or pn.endswith("/" + tail))):
                return "app.file", False
        rel = vn.lstrip("/")
        if rel and (pn == rel or pn.endswith("/" + rel)) and self.sensitive and self.sensitive.search(lower("/" + rel)):
            return "app.file_sensitive", False
        return None

    def _web(self, v, url, resolved, allow_hosts):
        u, lv = lower(url).strip(), lower(v).strip()
        if len(lv) < 2:
            return None
        m = _scheme.match(u)
        if m and m.group(1) in self.sets["dangerous_schemes"]:
            return ("app.web_scheme", False) if lv.startswith(m.group()) else None
        host = host_of(u)
        if not host or any(lower(a) in (host, _host_port(u)) for a in allow_hosts or ()):
            return None
        c = self.host_class(host)
        for ip in resolved or ():
            if c:
                break
            a = _strict_ip(ip)
            if a is not None:
                c = address_class(a)
        return ("app.web", False) if c and host_from(lv, host) else None

    def _bad_class(self, format, text):
        """Checks a class a deserialiser is about to create."""
        if format == "pickle":
            return any(text == g or g.endswith(".*") and text.startswith(g[:-1]) for g in self.lists["pickle_globals"])
        if format == "java":
            return any(text == g or g.endswith(".") and text.startswith(g) for g in self.lists["java_classes"])
        if format == "ruby":
            return any(text == g or g.endswith("::") and text.startswith(g) for g in self.lists.get("ruby_classes", ()))
        return format == "dotnet" and self._dotnet(text)

    def _dotnet(self, name):
        return lower(name).strip().startswith(tuple(self.lists["dotnet_types"]))

    def _data(self, v, text, format):
        if len(v) < 4 or v not in text and text not in v:
            return None
        if format == "php":
            hit = self.pat["php_object"].search(text)
        elif format == "yaml":
            hit = self.pat["yaml_object"].search(lower(text))
        elif format == "node":
            hit = self.pat["node_function"].search(text)
        elif format == "json":
            hit = any(self._dotnet(m.group(1)) for m in self.pat["json_type"].finditer(text))
        else:
            hit = False
        return ("app.deserialize", False) if hit else None
