# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Runs a Python fuzz target with Python alone.

A target defines TestOneInput(data), as for Atheris. Lines that run for the
first time say which inputs reach new code.
"""
import importlib.util
import os
import random
import sys
import time
import traceback
import types

ROOT = os.getcwd()
FRESH = [0]
BYTES = [0, 1, 0x7F, 0x80, 0xFF] + list(b" \n\"'\\[{(<-09,:=")
NUMBERS = [b"0", b"-1", b"255", b"256", b"65536", b"2147483648", b"4294967296", b"18446744073709551616", b"1e999"]
MAX = 4096


class Provider:
    """The part of FuzzedDataProvider that parsers use."""

    def __init__(self, data):
        self.d = data

    def ConsumeBytes(self, n):
        out, self.d = self.d[:n], self.d[n:]
        return out

    def ConsumeIntInRange(self, lo, hi):
        return lo + int.from_bytes(self.ConsumeBytes(8), "little") % (hi - lo + 1)

    def ConsumeInt(self, n):
        return int.from_bytes(self.ConsumeBytes(n), "little", signed=True)

    def ConsumeBool(self):
        return bool(self.ConsumeIntInRange(0, 1))

    def ConsumeUnicode(self, n):
        return self.ConsumeBytes(n).decode("utf-8", "replace")

    ConsumeUnicodeNoSurrogates = ConsumeString = ConsumeUnicode

    def remaining_bytes(self):
        return len(self.d)


def shim():
    m = types.ModuleType("atheris")
    m.found = None

    class Nothing:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def setup(argv, fn, *a, **k):
        m.found = fn
        return argv

    m.Setup, m.Fuzz, m.FuzzedDataProvider = setup, lambda: None, Provider
    m.instrument_imports, m.instrument_all, m.instrument_func = lambda *a, **k: Nothing(), lambda: None, lambda f: f
    sys.modules["atheris"] = m
    return m


def watch():
    mine = os.path.abspath(__file__)
    ours = lambda f: f.startswith(ROOT + os.sep) and f != mine
    if hasattr(sys, "monitoring"):
        mon = sys.monitoring
        mon.use_tool_id(mon.COVERAGE_ID, "kestiro")

        def line(code, _):
            if ours(code.co_filename):
                FRESH[0] += 1
            return mon.DISABLE

        mon.register_callback(mon.COVERAGE_ID, mon.events.LINE, line)
        mon.set_events(mon.COVERAGE_ID, mon.events.LINE)
        return
    seen = set()

    def trace(frame, event, arg):
        if not ours(frame.f_code.co_filename):
            return None
        k = (frame.f_code.co_filename, frame.f_lineno)
        if k not in seen:
            seen.add(k)
            FRESH[0] += 1
        return trace

    sys.settrace(trace)


def load(path):
    m = shim()
    sys.path[:0] = [os.path.dirname(os.path.abspath(path)), ROOT, os.path.join(ROOT, "src")]
    spec = importlib.util.spec_from_file_location("kestiro_target", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fn = getattr(mod, "TestOneInput", None) or m.found
    if fn is None:
        sys.exit("the target defines no TestOneInput(data)")
    return fn


def crash(e):
    print("KESTIRO-CRASH %s: %s" % (type(e).__name__, " ".join(str(e).split())[:300]))
    all_ = [f for f in reversed(traceback.extract_tb(e.__traceback__)) if os.path.abspath(f.filename) != os.path.abspath(__file__)]
    own = [f for f in all_ if f.filename.startswith(ROOT + os.sep)]
    for f in (own or all_)[:30]:
        print("  at %s %s:%s" % (f.name, os.path.relpath(f.filename, ROOT) if own else f.filename, f.lineno))
    print("KESTIRO-CRASH-END", flush=True)


def mutate(r, base, corpus, words):
    d = bytearray(base)
    for _ in range(1 + r.randrange(4)):
        at, op = r.randrange(len(d) + 1), r.randrange(11)
        if op == 0 and d:
            d[r.randrange(len(d))] ^= 1 << r.randrange(8)
        elif op == 1 and d:
            d[r.randrange(len(d))] = r.choice(BYTES)
        elif op == 2:
            d[at:at] = r.randbytes(1 + r.randrange(8)) if hasattr(r, "randbytes") else os.urandom(4)
        elif op == 3 and d:
            a = r.randrange(len(d))
            del d[a : a + 1 + r.randrange(16)]
        elif op == 4 and d:
            a = r.randrange(len(d))
            d[at:at] = d[a : a + 1 + r.randrange(32)]
        elif op in (5, 6) and words:
            d[at:at] = r.choice(words)
        elif op == 7 and words:
            w = r.choice(words)
            d[at : at + len(w)] = w
        elif op == 8 and corpus:
            o = r.choice(corpus)
            d[at:] = o[r.randrange(len(o) + 1) :]
        elif op == 9:
            end = at
            while end < len(d) and 48 <= d[end] <= 57:
                end += 1
            d[at:end] = r.choice(NUMBERS)
        elif op == 10 and r.randrange(40) == 0:
            w = r.choice(words) if words and r.randrange(2) else bytes([r.choice(BYTES)])
            d[at:at] = w * (1 + r.randrange(60000 // len(w)))
            return bytes(d)
    return bytes(d[: max(MAX, len(base))])


def main():
    mode, target = sys.argv[1], sys.argv[2]
    if mode == "replay":
        fn = load(target)
        with open(sys.argv[3], "rb") as f:
            data = f.read()
        try:
            fn(data)
        except KeyboardInterrupt:
            raise
        except BaseException as e:
            crash(e)
            os._exit(77)
        return
    state, limit = sys.argv[3], float(sys.argv[4])
    watch()
    fn = load(target)
    words = [bytes.fromhex(l) for l in open(state + "/dict").read().split()]
    names = sorted(os.listdir(state + "/corpus"))
    first = [bytes.fromhex(l) for l in open(state + "/first").read().split()]
    todo = words[::-1] + first + [b""] + [open(os.path.join(state, "corpus", n), "rb").read() for n in reversed(names) if os.path.isfile(os.path.join(state, "corpus", n))]
    corpus, r, n = [], random.Random(), 0
    begin = said = time.time()
    last = open(state + "/last", "wb", buffering=0)
    while True:
        if todo:
            data = todo.pop()
        else:
            data = mutate(r, r.choice(corpus if r.randrange(3) == 0 else corpus[-8:]) if corpus else b"", corpus, words)
        last.seek(0)
        last.write(data)
        last.truncate(len(data))
        before, n = FRESH[0], n + 1
        try:
            fn(data)
        except KeyboardInterrupt:
            raise
        except BaseException as e:
            with open("%s/art/crash-%d" % (state, n), "wb") as f:
                f.write(data)
            crash(e)
            print("#%d cov: %d\nstat::number_of_executed_units: %d" % (n, FRESH[0], n), flush=True)
            os._exit(77)
        if FRESH[0] > before or not corpus:
            corpus.append(data)
            with open("%s/corpus/in-%d-%d" % (state, os.getpid(), n), "wb") as f:
                f.write(data)
        now = time.time()
        if now - said > 2:
            said = now
            print("#%d cov: %d" % (n, FRESH[0]), flush=True)
        if now - begin > limit:
            break
    print("#%d cov: %d\nstat::number_of_executed_units: %d" % (n, FRESH[0], n), flush=True)


main()
