# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""A small shop that opentelemetry-instrument watches. prove.py sends it attacks. The shop knows nothing of Kestiro."""
from flask import Flask, abort, request
from opentelemetry import trace
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)
PLACES = {"NL": (52.4, 4.9), "AU": (-33.9, 151.2)}


@app.post("/login")
def login():
    span = trace.get_current_span()
    span.set_attribute("enduser.id", request.form["user"])
    if place := request.headers.get("X-Place"):  # as an address database would say
        span.set_attributes({"client.geo.country_iso_code": place, "client.geo.location.lat": PLACES[place][0], "client.geo.location.lon": PLACES[place][1]})
    if request.form["password"] != "right":
        abort(401)
    return "welcome"


@app.get("/orders/<int:n>")
def order(n):
    return f"order {n}"


@app.get("/pages/<name>")
def page(name):
    return name


@app.get("/")
def home():
    return "shop"


app.wsgi_app = ProxyFix(app.wsgi_app)
if __name__ == "__main__":
    app.run("0.0.0.0", 8000, threaded=True)
