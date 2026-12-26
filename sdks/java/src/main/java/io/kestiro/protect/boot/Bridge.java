// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.protect.boot;

import java.util.List;
import java.util.concurrent.Callable;
import java.util.function.Supplier;

/**
 * The one class the added checks call. It is loaded where the Java classes themselves live, so that code in
 * java.io and in the app reach the same library.
 */
public abstract class Bridge {
    /** Null until the library is ready, and in a program without it. */
    public static volatile Bridge on;

    /** Whether this thread is working on a request. */
    public abstract boolean handling();

    public abstract boolean enter(Object request, Object response);

    public abstract boolean leave(Object request, Object response);

    public abstract void body(byte[] b, int off, int n);

    public abstract void field(String name, Object value);

    public abstract void sql(Object target, String sql);

    public abstract void program(List<String> command);

    public abstract void file(Object path);

    public abstract void url(String url);

    public abstract void connect(Object address);

    public abstract void lookup(String name);

    public abstract void template(Object text);

    public abstract void javaClass(String name);

    public abstract void yaml(Object text);

    public abstract Runnable wrap(Runnable r);

    public abstract <T> Supplier<T> wrap(Supplier<T> s);

    public abstract <T> Callable<T> wrap(Callable<T> c);
}
