# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""The two ways a Python web server calls an app: WSGI and ASGI."""

import io

from .core import KestiroBlocked, Request, blocked_answer, current


class _Rest(io.RawIOBase):
    """The part of a body that was read already, then the rest of it."""

    def __init__(self, head, stream):
        self.head, self.stream = io.BytesIO(head), stream

    def readable(self):
        return True

    def readinto(self, b):
        data = self.head.read(len(b)) or self.stream.read(len(b))
        b[:len(data)] = data
        return len(data)


def call_wsgi(p, app, environ, start_response):
    """Calls a WSGI app with its request checked."""
    if p.off or p.config.off or "kestiro" in environ:
        return app(environ, start_response)
    limit = p.config.max_body
    try:
        length = int(environ.get("CONTENT_LENGTH") or 0)
    except ValueError:
        length = 0
    body = b""
    if length > 0 or environ.get("wsgi.input_terminated"):
        stream = environ["wsgi.input"]
        want = limit if environ.get("wsgi.input_terminated") else min(length, limit)
        parts = []
        while want > 0:
            b = stream.read(want)
            if not b:
                break
            parts.append(b)
            want -= len(b)
        body = b"".join(parts)
        whole = want > 0 or 0 < length <= limit
        environ["wsgi.input"] = io.BytesIO(body) if whole else io.BufferedReader(_Rest(body, stream))
    headers = {k[5:].replace("_", "-").lower(): v for k, v in environ.items() if k.startswith("HTTP_")}
    headers["content-type"] = environ.get("CONTENT_TYPE") or ""
    # A server decodes the path before the app sees it. The raw form shows
    # how it was sent, when the server passes it on.
    raw = environ.get("REQUEST_URI") or environ.get("RAW_URI")
    path = raw.partition("?")[0] if raw and raw.startswith("/") else (environ.get("SCRIPT_NAME", "") + environ.get("PATH_INFO", "")).encode("latin-1", "replace").decode("utf-8", "replace")
    rq = Request(environ.get("REQUEST_METHOD", "GET"), path, environ.get("QUERY_STRING", ""), headers, environ.get("REMOTE_ADDR") or "", body)
    environ["kestiro"] = rq
    answer = p.refuse(rq)
    if answer:
        start_response("403 Forbidden", [("Content-Type", answer[0]), ("Content-Length", str(len(answer[1]))), ("Cache-Control", "no-store")])
        return [answer[1]]
    swapped, started = [], []

    def refused(exc_info=None):
        kind, b = blocked_answer(rq, rq.stop)
        swapped.append(b)
        write = start_response("403 Forbidden", [("Content-Type", kind), ("Content-Length", str(len(b))), ("Cache-Control", "no-store")], exc_info)
        return lambda data: write(b"")

    def start(status, response_headers, exc_info=None):
        if rq.stop and status[:1] == "5":
            # The framework turned our refusal into a server error.
            return refused(exc_info)
        started.append(True)
        return start_response(status, response_headers, exc_info)

    token = current.set(rq)
    try:
        result = app(environ, start)
    except KestiroBlocked:
        if started or swapped:
            raise
        refused()
        return swapped
    finally:
        current.reset(token)
    if swapped:
        if hasattr(result, "close"):
            result.close()
        return swapped
    return _Body(result, rq, swapped)


class _Body:
    """Keeps the request in place while the app streams its answer."""

    def __init__(self, result, rq, swapped):
        self.result, self.rq, self.swapped = result, rq, swapped

    def __iter__(self):
        it = iter(self.result)
        while True:
            token = current.set(self.rq)
            try:
                b = next(it)
            except StopIteration:
                return
            finally:
                current.reset(token)
            if self.swapped:
                yield self.swapped[0]
                return
            yield b

    def close(self):
        if hasattr(self.result, "close"):
            self.result.close()


async def call_asgi(p, app, scope, receive, send):
    """Calls an ASGI app with its request checked."""
    if scope["type"] != "http" or p.off or p.config.off or "kestiro" in scope:
        return await app(scope, receive, send)
    messages, body = [], b""
    while len(body) < p.config.max_body:
        m = await receive()
        messages.append(m)
        body += m.get("body", b"")
        if m["type"] != "http.request" or not m.get("more_body"):
            break
    headers = {}
    for k, v in scope["headers"]:
        k, v = k.decode("latin-1").lower(), v.decode("utf-8", "replace")
        headers[k] = headers[k] + ("; " if k == "cookie" else ", ") + v if k in headers else v
    raw = scope.get("raw_path")
    path = raw.decode("latin-1").partition("?")[0] if raw else scope["path"]
    rq = Request(scope["method"], path, scope.get("query_string", b"").decode("latin-1"), headers, (scope.get("client") or ("",))[0], body)
    scope = dict(scope, kestiro=rq)
    done, started = [], []

    async def refuse(answer):
        done.append(True)
        await send({"type": "http.response.start", "status": 403, "headers": [
            (b"content-type", answer[0].encode()), (b"content-length", str(len(answer[1])).encode()), (b"cache-control", b"no-store")]})
        await send({"type": "http.response.body", "body": answer[1]})

    answer = p.refuse(rq)
    if answer:
        return await refuse(answer)

    async def replay():
        return messages.pop(0) if messages else await receive()

    async def checked(message):
        if done:
            return
        if message["type"] == "http.response.start" and rq.stop and message["status"] >= 500:
            # The framework turned our refusal into a server error.
            return await refuse(blocked_answer(rq, rq.stop))
        started.append(True)
        await send(message)

    token = current.set(rq)
    try:
        await app(scope, replay, checked)
    except Exception as e:
        # Starlette sends its error page and raises the error again for the
        # server's log. A refused call is not a fault of the app.
        if isinstance(e, KestiroBlocked) and not started and not done:
            await refuse(blocked_answer(rq, rq.stop))
        elif not done:
            raise
    finally:
        current.reset(token)
