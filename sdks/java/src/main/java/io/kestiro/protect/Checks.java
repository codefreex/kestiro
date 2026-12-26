// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.protect;

import io.kestiro.protect.boot.Bridge;
import java.io.File;
import java.io.ObjectStreamClass;
import java.net.URL;
import java.nio.ByteBuffer;
import java.util.concurrent.Callable;
import java.util.function.Supplier;
import net.bytebuddy.asm.Advice;
import net.bytebuddy.implementation.bytecode.assign.Assigner;

/** The few lines that are placed in front of each watched method. They are copied into it, so they only name {@link Bridge}. */
final class Checks {
    private Checks() {}

    static final class Entry {
        @Advice.OnMethodEnter(skipOn = Advice.OnNonDefaultValue.class)
        static boolean enter(@Advice.Argument(value = 0, typing = Assigner.Typing.DYNAMIC) Object req,
            @Advice.Argument(value = 1, typing = Assigner.Typing.DYNAMIC) Object res, @Advice.Local("outer") boolean outer) {
            Bridge b = Bridge.on;
            if (b == null || b.handling()) return false;
            outer = true;
            return b.enter(req, res);
        }

        @Advice.OnMethodExit(onThrowable = Throwable.class)
        static void leave(@Advice.Argument(value = 0, typing = Assigner.Typing.DYNAMIC) Object req,
            @Advice.Argument(value = 1, typing = Assigner.Typing.DYNAMIC) Object res, @Advice.Local("outer") boolean outer,
            @Advice.Thrown(readOnly = false) Throwable thrown) {
            Bridge b = Bridge.on;
            if (outer && b != null && b.leave(req, res)) thrown = null;
        }
    }

    static final class TomcatBody {
        @Advice.OnMethodExit
        static void exit(@Advice.FieldValue("bb") ByteBuffer bb, @Advice.Return int n) {
            Bridge b = Bridge.on;
            if (b == null || n == 0 || !b.handling()) return;
            byte[] copy = new byte[n > 0 ? bb.remaining() : 0];
            bb.duplicate().get(copy);
            b.body(copy, 0, n > 0 ? copy.length : -1);
        }
    }

    static final class StreamBody {
        @Advice.OnMethodExit
        static void exit(@Advice.Argument(0) byte[] buf, @Advice.Argument(1) int off, @Advice.Return int n) {
            Bridge b = Bridge.on;
            if (b != null && n != 0) b.body(buf, off, n);
        }
    }

    static final class Field {
        @Advice.OnMethodEnter
        static void enter(@Advice.Argument(0) String name, @Advice.Argument(1) String value) {
            Bridge b = Bridge.on;
            if (b != null) b.field(name, value);
        }
    }

    static final class Sql {
        @Advice.OnMethodEnter
        static void enter(@Advice.This Object self, @Advice.Argument(0) String sql) {
            Bridge b = Bridge.on;
            if (b != null) b.sql(self, sql);
        }
    }

    static final class Program {
        @Advice.OnMethodEnter
        static void enter(@Advice.This ProcessBuilder self) {
            Bridge b = Bridge.on;
            if (b != null) b.program(self.command());
        }
    }

    static final class FirstFile {
        @Advice.OnMethodEnter
        static void enter(@Advice.Argument(value = 0, typing = Assigner.Typing.DYNAMIC) Object path) {
            Bridge b = Bridge.on;
            if (b != null) b.file(path);
        }
    }

    static final class SecondFile {
        @Advice.OnMethodEnter
        static void enter(@Advice.Argument(value = 1, typing = Assigner.Typing.DYNAMIC) Object path) {
            Bridge b = Bridge.on;
            if (b != null) b.file(path);
        }
    }

    static final class ThisFile {
        @Advice.OnMethodEnter
        static void enter(@Advice.This File self) {
            Bridge b = Bridge.on;
            if (b != null) b.file(self);
        }
    }

    static final class Url {
        @Advice.OnMethodEnter
        static void enter(@Advice.This URL self) {
            Bridge b = Bridge.on;
            if (b != null && b.handling()) b.url(self.toString());
        }
    }

    static final class Connect {
        @Advice.OnMethodEnter
        static void enter(@Advice.Argument(value = 0, typing = Assigner.Typing.DYNAMIC) Object address) {
            Bridge b = Bridge.on;
            if (b != null) b.connect(address);
        }
    }

    static final class Lookup {
        @Advice.OnMethodEnter
        static void enter(@Advice.Argument(0) String name) {
            Bridge b = Bridge.on;
            if (b != null) b.lookup(name);
        }
    }

    static final class Template0 {
        @Advice.OnMethodEnter
        static void enter(@Advice.Argument(value = 0, typing = Assigner.Typing.DYNAMIC) Object text) {
            Bridge b = Bridge.on;
            if (b != null) b.template(text);
        }
    }

    static final class Template1 {
        @Advice.OnMethodEnter
        static void enter(@Advice.Argument(value = 1, typing = Assigner.Typing.DYNAMIC) Object text) {
            Bridge b = Bridge.on;
            if (b != null) b.template(text);
        }
    }

    static final class Template2 {
        @Advice.OnMethodEnter
        static void enter(@Advice.Argument(value = 2, typing = Assigner.Typing.DYNAMIC) Object text) {
            Bridge b = Bridge.on;
            if (b != null) b.template(text);
        }
    }

    static final class Template3 {
        @Advice.OnMethodEnter
        static void enter(@Advice.Argument(value = 3, typing = Assigner.Typing.DYNAMIC) Object text) {
            Bridge b = Bridge.on;
            if (b != null) b.template(text);
        }
    }

    static final class JavaClass {
        @Advice.OnMethodExit
        static void exit(@Advice.Return ObjectStreamClass c) {
            Bridge b = Bridge.on;
            if (b != null && c != null) b.javaClass(c.getName());
        }
    }

    static final class Yaml {
        @Advice.OnMethodEnter
        static void enter(@Advice.Argument(value = 0, typing = Assigner.Typing.DYNAMIC) Object text) {
            Bridge b = Bridge.on;
            if (b != null) b.yaml(text);
        }
    }

    static final class CarryRunnable {
        @Advice.OnMethodEnter
        static void enter(@Advice.Argument(value = 0, readOnly = false) Runnable r) {
            Bridge b = Bridge.on;
            if (b != null) r = b.wrap(r);
        }
    }

    static final class CarryCallable {
        @Advice.OnMethodEnter
        static void enter(@Advice.Argument(value = 0, readOnly = false) Callable<?> c) {
            Bridge b = Bridge.on;
            if (b != null) c = b.wrap(c);
        }
    }

    static final class CarryRunnable1 {
        @Advice.OnMethodEnter
        static void enter(@Advice.Argument(value = 1, readOnly = false) Runnable r) {
            Bridge b = Bridge.on;
            if (b != null) r = b.wrap(r);
        }
    }

    static final class CarrySupplier1 {
        @Advice.OnMethodEnter
        static void enter(@Advice.Argument(value = 1, readOnly = false) Supplier<?> s) {
            Bridge b = Bridge.on;
            if (b != null) s = b.wrap(s);
        }
    }
}
