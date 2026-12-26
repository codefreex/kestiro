// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.protect;

import java.io.OutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Enumeration;

/** Reads requests and writes answers of any Servlet version, javax or jakarta. */
final class Servlets {
    private static final String MARK = "io.kestiro.protect.request";

    private final Method getMethod, getRequestURI, getQueryString, getHeaderNames, getHeaders, getHeader, getRemoteAddr, getAttribute, setAttribute;
    private final Method isCommitted, reset, setStatus, setContentType, setHeader, getOutputStream;

    private Servlets(Class<?> req, Class<?> res) throws NoSuchMethodException {
        getMethod = req.getMethod("getMethod");
        getRequestURI = req.getMethod("getRequestURI");
        getQueryString = req.getMethod("getQueryString");
        getHeaderNames = req.getMethod("getHeaderNames");
        getHeaders = req.getMethod("getHeaders", String.class);
        getHeader = req.getMethod("getHeader", String.class);
        getRemoteAddr = req.getMethod("getRemoteAddr");
        getAttribute = req.getMethod("getAttribute", String.class);
        setAttribute = req.getMethod("setAttribute", String.class, Object.class);
        isCommitted = res.getMethod("isCommitted");
        reset = res.getMethod("reset");
        setStatus = res.getMethod("setStatus", int.class);
        setContentType = res.getMethod("setContentType", String.class);
        setHeader = res.getMethod("setHeader", String.class, String.class);
        getOutputStream = res.getMethod("getOutputStream");
    }

    // One entry per request class, kept with the class itself so that a removed app can be unloaded.
    private static final ClassValue<Servlets[]> KNOWN = new ClassValue<>() {
        @Override
        protected Servlets[] computeValue(Class<?> c) {
            Class<?> req = face(c, "servlet.http.HttpServletRequest");
            if (req == null) return new Servlets[1];
            try {
                String res = req.getName().replace("Request", "Response");
                return new Servlets[] {new Servlets(req, Class.forName(res, false, req.getClassLoader()))};
            } catch (ReflectiveOperationException e) {
                return new Servlets[1];
            }
        }
    };

    private static Class<?> face(Class<?> c, String name) {
        for (; c != null; c = c.getSuperclass()) {
            for (Class<?> i : c.getInterfaces()) {
                if (i.getName().equals("jakarta." + name) || i.getName().equals("javax." + name)) return i;
                Class<?> up = face(i, name);
                if (up != null) return up;
            }
        }
        return null;
    }

    /** Null when this is not an HTTP request. */
    static Servlets of(Object request) {
        return request == null ? null : KNOWN.get(request.getClass())[0];
    }

    Request known(Object req) throws ReflectiveOperationException {
        Object r = getAttribute.invoke(req, MARK);
        return r instanceof Request ? (Request) r : null;
    }

    Request open(Object req) throws ReflectiveOperationException {
        String uri = (String) getRequestURI.invoke(req);
        String path = uri == null ? "/" : uri;
        int semi = path.indexOf(';');
        String clean = Text.percentDecode(semi < 0 ? path : path.replaceAll(";[^/]*", ""));
        Request rq = new Request((String) getMethod.invoke(req), clean);
        rq.clientIp = Json.str(getRemoteAddr.invoke(req));
        rq.add("path", "", path);
        String q = (String) getQueryString.invoke(req);
        if (q != null) rq.addForm("query", q);
        Enumeration<?> names = (Enumeration<?>) getHeaderNames.invoke(req);
        while (names != null && names.hasMoreElements()) {
            String n = String.valueOf(names.nextElement());
            for (Object v : Collections.list((Enumeration<?>) getHeaders.invoke(req, n))) rq.header(n, String.valueOf(v));
        }
        String key = null;
        for (String h : new String[] {"X-Api-Key", "Api-Key", "X-Auth-Token"}) if (key == null) key = (String) getHeader.invoke(req, h);
        rq.authorize((String) getHeader.invoke(req, "Authorization"), key);
        setAttribute.invoke(req, MARK, rq);
        return rq;
    }

    /** Answers with 403. Returns false when the app has already sent a part of its own answer. */
    boolean refuse(Object res, String type, String text) throws ReflectiveOperationException, java.io.IOException {
        if ((Boolean) isCommitted.invoke(res)) return false;
        reset.invoke(res);
        setStatus.invoke(res, 403);
        setHeader.invoke(res, "Cache-Control", "no-store");
        setContentType.invoke(res, type);
        OutputStream out = (OutputStream) getOutputStream.invoke(res);
        out.write(text.getBytes(StandardCharsets.UTF_8));
        out.flush();
        return true;
    }

    boolean refuse(Object req, Object res, String reference) throws ReflectiveOperationException, java.io.IOException {
        if (Json.str(getHeader.invoke(req, "Accept")).contains("text/html")) {
            return refuse(res, "text/html; charset=utf-8", "<!doctype html><title>Request blocked</title><h1>Request blocked</h1>"
                + "<p>This request looked like an attack, so it was stopped. Reference: " + reference + "</p>");
        }
        return refuse(res, "application/json", "{\"error\": \"This request was blocked.\", \"reference\": \"" + reference + "\"}");
    }
}
