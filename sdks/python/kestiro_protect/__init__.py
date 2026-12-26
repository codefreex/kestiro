# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Watches a Python app from the inside.

Call protect() before the rest of the app loads:

    import kestiro_protect
    kestiro_protect.protect()

Django, Flask, FastAPI and Starlette are recognised by themselves. For any
other framework, wrap the app with wsgi() or asgi().
"""

import functools

from .core import VERSION as __version__
from .core import KestiroBlocked, Protector, current
from .web import call_asgi, call_wsgi

__all__ = ["protect", "wsgi", "asgi", "set_user", "stopped", "KestiroBlocked", "__version__"]

_protector = None


def protect(**options):
    """Starts the library once and returns it."""
    global _protector
    if _protector is None:
        _protector = Protector(**options)
        if not _protector.off:
            from .hooks import install
            install(_protector)
    return _protector


def wsgi(app):
    """Wraps a WSGI app."""
    p = protect()

    @functools.wraps(app, updated=())
    def wrapped(environ, start_response):
        return call_wsgi(p, app, environ, start_response)
    return wrapped


def asgi(app):
    """Wraps an ASGI app."""
    p = protect()

    async def wrapped(scope, receive, send):
        await call_asgi(p, app, scope, receive, send)
    return wrapped


def set_user(user):
    """Names the signed-in user in the events of this request."""
    rq = current.get()
    if rq is not None:
        rq.user = str(user)[:200]


def stopped():
    """Whether Stop agents is on."""
    return _protector is not None and _protector.config.stopped
