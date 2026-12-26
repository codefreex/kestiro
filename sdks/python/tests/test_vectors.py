# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
import base64
import json
import os
import unittest

from kestiro_protect import ed25519
from kestiro_protect.config import open_config, open_rules, parse_token
from kestiro_protect.rules import Input, Rules

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = os.path.join(HERE, "..", "..", "spec")
RULES = os.path.join(HERE, "..", "kestiro_protect", "rules.json")


def read(path):
    with open(path, "rb") as f:
        return f.read()


def spec(name):
    return json.loads(read(os.path.join(SPEC, name)))


def inputs(items):
    return [Input(x["where"], x.get("name", ""), x["value"]) for x in items or []]


class Vectors(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self.rules = Rules(json.loads(read(RULES)))

    def test_rules_are_the_shared_file(self):
        self.assertEqual(read(RULES), read(os.path.join(SPEC, "rules.json")))

    def test_request_cases(self):
        for c in spec("vectors.json")["request"]:
            got = sorted(h.rule for h in self.rules.scan_request(inputs([c["input"]])))
            self.assertEqual(got, c["rules"] or [], c["input"]["value"])

    def test_REQ_MON002_call_cases(self):
        for c in spec("vectors.json")["calls"]:
            h = self.rules.check_call(inputs(c["inputs"]), **c["call"])
            self.assertEqual((h.rule if h else "", bool(h and h.monitor_only)), (c["want"], c.get("monitor_only", False)), (c["note"], c["call"], c["inputs"]))

    def test_REQ_MON003_settings_cases(self):
        v = spec("settings-vectors.json")
        key = base64.b64decode(v["public_key"])
        self.assertEqual(parse_token(v["token"]), ("app_test", "0123456789abcdef0123456789abcdef", key))
        c = open_config(v["signed"], key)
        with self.assertRaises(ValueError):
            open_config(v["changed"], key)
        with self.assertRaises(ValueError):
            open_rules(v["as_rules"], [key])
        new = open_rules(v["new_rules"], [bytes(32), key])
        self.assertEqual((new.version, len(new.scan_request([Input("query", "q", "a new-attack!")]))), (2, 1))
        for m in v["modes"]:
            self.assertEqual(c.mode_for(m["method"], m["path"], m["call"], m["rule"], m["category"]), m["want"], m)
        for t in v["temp"]:
            self.assertEqual([h.rule for h in c.match_temp(self.rules, t["method"], t["path"], inputs(t["inputs"]))], t["want"] or [], t["note"])

    def test_signature_code_without_other_packages(self):
        v = spec("settings-vectors.json")
        key, s = base64.b64decode(v["public_key"]), v["signed"]
        message, sig = b"kestiro-app-config/1\n" + base64.b64decode(s["payload"]), base64.b64decode(s["sig"])
        self.assertTrue(ed25519._verify(key, message, sig))
        self.assertFalse(ed25519._verify(key, message + b" ", sig))
        self.assertFalse(ed25519._verify(key, message, sig[:-1] + b"\x00"))


if __name__ == "__main__":
    unittest.main()
