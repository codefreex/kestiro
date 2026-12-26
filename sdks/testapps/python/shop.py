# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""A careless shop in Flask, Django or FastAPI. prove.py attacks it."""

import os

import kestiro_protect

kestiro_protect.protect()

import base64
import json
import pickle
import subprocess
import urllib.request

import jinja2
import psycopg
import psycopg_pool
import requests

FRAMEWORK = os.environ["FRAMEWORK"]
pool = psycopg_pool.ConnectionPool(os.environ["DATABASE_URL"], min_size=1, max_size=4, open=FRAMEWORK != "django", kwargs={"autocommit": True})


def rows(sql, *args):
    if FRAMEWORK == "django":
        from django.db import connection
        with connection.cursor() as c:
            c.execute(sql, args or None)
            return "\n".join(r[0] for r in c.fetchall())
    with pool.connection() as c:
        return "\n".join(r[0] for r in c.execute(sql, args or None).fetchall())


def greet(name):
    if FRAMEWORK == "django":
        from django.template import Context, Template
        return Template("Hello " + name).render(Context({}))
    return jinja2.Template("Hello " + name).render()


shop = {
    "hello": lambda q: "Hello " + q["name"],
    "items": lambda q: rows("SELECT name FROM items WHERE id = " + q["id"]),
    "find": lambda q: rows("SELECT name FROM items WHERE name = %s", q["name"]),
    "ping": lambda q: subprocess.run("echo pinging " + q["host"], shell=True, capture_output=True, text=True).stdout,
    "file": lambda q: open(os.path.join(os.environ["DOCS"], q["name"]), encoding="utf-8").read(),
    "fetch": lambda q: requests.get(q["url"], timeout=5).text if FRAMEWORK == "flask" else urllib.request.urlopen(q["url"], timeout=5).read().decode(),
    "partners": lambda q: requests.get(os.environ["INSIDE"] + "/partners", timeout=5).text,
    "greet": lambda q: greet(q["name"]),
    "load": lambda q: str(pickle.loads(base64.b64decode(q["data"]))),
    "note": lambda q: "saved %d" % len(q["text"]),
}


def form(content_type, body):
    if "json" in (content_type or ""):
        return json.loads(body)
    from urllib.parse import parse_qsl
    return dict(parse_qsl(body.decode()))


if FRAMEWORK == "flask":
    import flask
    app = flask.Flask(__name__)

    @app.route("/<what>", methods=["GET", "POST"])
    def answer(what):
        q = {**flask.request.args, **(flask.request.get_json(silent=True) or flask.request.form)}
        return flask.Response(shop[what](q), mimetype="text/plain")

elif FRAMEWORK == "fastapi":
    import fastapi
    app = fastapi.FastAPI()

    # One route runs in the thread pool, as "def" routes do; the other in the event loop.
    @app.get("/{what}")
    def answer(what: str, request: fastapi.Request):
        return fastapi.Response(shop[what](dict(request.query_params)), media_type="text/plain")

    @app.post("/{what}")
    async def post(what: str, request: fastapi.Request):
        return fastapi.Response(shop[what](form(request.headers.get("content-type"), await request.body())), media_type="text/plain")

else:
    import django
    from django.conf import settings
    from django.http import HttpResponse
    from django.urls import path
    from urllib.parse import urlsplit

    u = urlsplit(os.environ["DATABASE_URL"])
    settings.configure(
        ROOT_URLCONF=__name__, ALLOWED_HOSTS=["*"], SECRET_KEY="only for this test app", DEBUG=False, MIDDLEWARE=["django.middleware.common.CommonMiddleware"],
        TEMPLATES=[{"BACKEND": "django.template.backends.django.DjangoTemplates"}],
        DATABASES={"default": {"ENGINE": "django.db.backends.postgresql", "HOST": u.hostname, "PORT": u.port, "USER": u.username, "PASSWORD": u.password,
                               "NAME": u.path[1:], "CONN_MAX_AGE": 60}})
    django.setup()

    def answer(request, what):
        q = {**request.GET.dict(), **(form(request.content_type, request.body) if request.method == "POST" else {})}
        return HttpResponse(shop[what](q), content_type="text/plain")

    urlpatterns = [path("<what>", answer)]
    from django.core.wsgi import get_wsgi_application
    app = get_wsgi_application()
