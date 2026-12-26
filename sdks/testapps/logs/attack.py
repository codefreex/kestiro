# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Sends one kind of traffic to the shop. The far addresses are from the ranges for documentation."""
import sys

import requests

what, url = sys.argv[1:]


def ask(ip, path, user=None, password="wrong", place=None):
    h = {"X-Forwarded-For": ip, "User-Agent": "Mozilla/5.0"} | ({"X-Place": place} if place else {})
    if user:
        return requests.post(url + "/login", data={"user": user, "password": password}, headers=h, timeout=10).status_code
    return requests.get(url + path, headers=h, timeout=10).status_code


def ordinary():
    for i in range(40):  # people behind different addresses, with a wrong password now and then
        ip = f"203.0.113.{i}"
        ask(ip, "/")
        for n in range(5):
            ask(ip, f"/pages/p{(i + n) % 60}")
        ask(ip, f"/orders/{1000 + i}")
        if i % 4 == 0:
            ask(ip, "", f"person{i}")
        ask(ip, "", f"person{i}", "right", "NL")


def brute_force():
    for _ in range(12):
        ask("198.51.100.1", "", "admin")


def credential_stuffing():
    for i in range(8):
        ask("198.51.100.2", "", f"someone{i}@example.com")


def scraping():
    for i in range(320):
        ask("198.51.100.3", f"/pages/{i}")


def enumeration():
    for i in range(40):
        ask("198.51.100.4", f"/orders/{i}")


def impossible_travel():
    ask("198.51.100.5", "", "traveller", "right", "NL")
    ask("198.51.100.6", "", "traveller", "right", "AU")


globals()[what]()
