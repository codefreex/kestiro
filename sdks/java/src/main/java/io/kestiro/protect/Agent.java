// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.protect;

import static net.bytebuddy.matcher.ElementMatchers.declaresMethod;
import static net.bytebuddy.matcher.ElementMatchers.hasSuperType;
import static net.bytebuddy.matcher.ElementMatchers.isAbstract;
import static net.bytebuddy.matcher.ElementMatchers.isConstructor;
import static net.bytebuddy.matcher.ElementMatchers.isInterface;
import static net.bytebuddy.matcher.ElementMatchers.nameStartsWith;
import static net.bytebuddy.matcher.ElementMatchers.named;
import static net.bytebuddy.matcher.ElementMatchers.namedOneOf;
import static net.bytebuddy.matcher.ElementMatchers.not;
import static net.bytebuddy.matcher.ElementMatchers.takesArgument;
import static net.bytebuddy.matcher.ElementMatchers.takesArguments;

import io.kestiro.protect.boot.Bridge;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.Reader;
import java.lang.instrument.Instrumentation;
import java.net.SocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.ProtectionDomain;
import java.util.concurrent.Callable;
import java.util.function.Supplier;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import net.bytebuddy.ByteBuddy;
import net.bytebuddy.agent.builder.AgentBuilder;
import net.bytebuddy.asm.Advice;
import net.bytebuddy.description.method.MethodDescription;
import net.bytebuddy.description.type.TypeDescription;
import net.bytebuddy.dynamic.DynamicType;
import net.bytebuddy.dynamic.scaffold.TypeValidation;
import net.bytebuddy.matcher.ElementMatcher;
import net.bytebuddy.utility.JavaModule;

/** Starts the library: java -javaagent:kestiro-protect.jar -jar app.jar */
public final class Agent {
    private Agent() {}

    public static void agentmain(String args, Instrumentation inst) {
        premain(args, inst);
    }

    /** The app starts in every case. When the library cannot, it says so once. */
    public static void premain(String args, Instrumentation inst) {
        if (Protector.setting("KESTIRO_APP_PROTECT").equalsIgnoreCase("off")) return;
        try {
            share(inst);
            Start.run(inst);
        } catch (Exception | LinkageError e) {
            System.err.println("kestiro: the app runs without protection: " + e.getMessage());
        }
    }

    /**
     * Loads the watched classes of Java itself first. A class that the app is the first to use would be asked for again
     * while it is being changed, which Java refuses.
     */
    private static void preload() throws ClassNotFoundException {
        for (String name : new String[] {"java.lang.ProcessBuilder", "java.io.FileInputStream", "java.io.FileOutputStream", "java.io.RandomAccessFile",
            "java.io.File", "java.nio.file.Files", "java.nio.channels.FileChannel", "java.net.URL", "java.net.Socket", "sun.nio.ch.SocketChannelImpl",
            "java.io.ObjectInputStream", "java.util.concurrent.ThreadPoolExecutor", "java.util.concurrent.AbstractExecutorService",
            "java.util.concurrent.CompletableFuture"}) {
            Class.forName(name);
        }
        for (Class<?> c : Checks.class.getDeclaredClasses()) c.getDeclaredMethods();
    }

    /** Puts the bridge class where java.io and the app can both see it. */
    private static void share(Instrumentation inst) throws IOException {
        String name = "io/kestiro/protect/boot/Bridge.class";
        Path jar = Files.createTempFile("kestiro-protect-", ".jar");
        jar.toFile().deleteOnExit();
        try (InputStream in = Agent.class.getClassLoader().getResourceAsStream(name);
            OutputStream f = Files.newOutputStream(jar);
            JarOutputStream out = new JarOutputStream(f)) {
            out.putNextEntry(new JarEntry(name));
            in.transferTo(out);
            out.closeEntry();
        }
        inst.appendToBootstrapClassLoaderSearch(new JarFile(jar.toFile()));
    }

    /** Apart from Agent, so that the bridge class is not looked for before share has run. */
    private static final class Start {
        static void run(Instrumentation inst) throws Exception {
            Protector p = new Protector(Protector.setting("KESTIRO_APP_URL"), Protector.setting("KESTIRO_APP_TOKEN"),
                Protector.setting("KESTIRO_APP_MODE"), Protector.setting("KESTIRO_APP_CACHE"), null);
            Hooks h = new Hooks(p);
            preload();
            install(inst, p);
            Hooks.installed = h;
            Bridge.on = h;
            p.start();
        }
    }

    private static AgentBuilder.Transformer with(Class<?> check, ElementMatcher<? super MethodDescription> methods) {
        ElementMatcher.Junction<MethodDescription> real = not(isAbstract());
        return new AgentBuilder.Transformer() {
            @Override
            public DynamicType.Builder<?> transform(DynamicType.Builder<?> b, TypeDescription t, ClassLoader l, JavaModule m, ProtectionDomain d) {
                return b.visit(Advice.to(check).on(real.and(methods)));
            }
        };
    }

    private static ElementMatcher.Junction<MethodDescription> sqlMethods() {
        return ElementMatcherTypes.method(namedOneOf("execute", "executeQuery", "executeUpdate", "executeLargeUpdate", "addBatch", "prepareStatement", "prepareCall"))
            .and(takesArgument(0, String.class));
    }

    private static ElementMatcher.Junction<MethodDescription> servletMethods() {
        ElementMatcher.Junction<MethodDescription> first = ElementMatcherTypes.method(takesArgument(0, namedOneOf("jakarta.servlet.ServletRequest", "javax.servlet.ServletRequest")));
        return first.and(ElementMatcherTypes.method(named("service")).and(takesArguments(2)).or(ElementMatcherTypes.method(named("doFilter")).and(takesArguments(3))));
    }

    /** Gives the matchers a fixed type, which javac cannot work out in long chains. */
    private static final class ElementMatcherTypes {
        @SuppressWarnings("unchecked")
        static ElementMatcher.Junction<MethodDescription> method(ElementMatcher.Junction<?> m) {
            return (ElementMatcher.Junction<MethodDescription>) m;
        }

        @SuppressWarnings("unchecked")
        static ElementMatcher.Junction<TypeDescription> type(ElementMatcher.Junction<?> m) {
            return (ElementMatcher.Junction<TypeDescription>) m;
        }
    }

    private static ElementMatcher.Junction<TypeDescription> type(String... names) {
        return ElementMatcherTypes.type(namedOneOf(names));
    }

    private static ElementMatcher.Junction<MethodDescription> method(String... names) {
        return ElementMatcherTypes.method(namedOneOf(names));
    }

    private static ElementMatcher.Junction<TypeDescription> below(String... supers) {
        return ElementMatcherTypes.type(hasSuperType(namedOneOf(supers)));
    }

    static void install(Instrumentation inst, Protector p) {
        ElementMatcher.Junction<TypeDescription> app = ElementMatcherTypes.type(not(isInterface())).and(not(nameStartsWith("java.")));
        // Pools pass the statement on to the real driver, which is checked and knows its own dialect.
        ElementMatcher.Junction<TypeDescription> pool = ElementMatcherTypes.type(nameStartsWith("com.zaxxer.hikari.")).or(nameStartsWith("org.apache.commons.dbcp"))
            .or(nameStartsWith("org.apache.tomcat.jdbc.")).or(nameStartsWith("org.apache.tomcat.dbcp.")).or(nameStartsWith("com.mchange."));
        AgentBuilder a = new AgentBuilder.Default(new ByteBuddy().with(TypeValidation.DISABLED))
            .disableClassFormatChanges()
            .with(AgentBuilder.RedefinitionStrategy.RETRANSFORMATION)
            .with(new AgentBuilder.Listener.Adapter() {
                @Override
                public void onError(String type, ClassLoader l, JavaModule m, boolean loaded, Throwable e) {
                    p.log("a class could not be watched: " + type + ": " + e);
                }
            })
            .ignore(nameStartsWith("net.bytebuddy.").or(nameStartsWith("io.kestiro.protect.")));

        // Requests. The first test reads only the class itself, so most classes cost next to nothing.
        a = a.type(app.and(declaresMethod(servletMethods()))
                .and(below("jakarta.servlet.Servlet", "javax.servlet.Servlet", "jakarta.servlet.Filter", "javax.servlet.Filter")))
            .transform(with(Checks.Entry.class, servletMethods()));
        a = a.type(type("org.apache.catalina.connector.InputBuffer"))
            .transform(with(Checks.TomcatBody.class, method("realReadBytes").and(takesArguments(0))));
        a = a.type(type("org.eclipse.jetty.server.HttpInput", "org.eclipse.jetty.ee8.nested.HttpInput", "org.eclipse.jetty.ee9.nested.HttpInput",
                "org.eclipse.jetty.ee10.servlet.HttpInput", "org.eclipse.jetty.ee11.servlet.HttpInput", "io.undertow.servlet.spec.ServletInputStreamImpl"))
            .transform(with(Checks.StreamBody.class, method("read").and(takesArguments(byte[].class, int.class, int.class))));
        a = a.type(type("io.undertow.server.handlers.form.FormData"))
            .transform(with(Checks.Field.class, method("add").and(takesArgument(0, String.class)).and(takesArgument(1, String.class))));

        // Databases
        a = a.type(app.and(not(pool)).and(declaresMethod(sqlMethods())).and(below("java.sql.Statement", "java.sql.Connection")))
            .transform(with(Checks.Sql.class, sqlMethods()));

        // Programs, files and addresses
        a = a.type(type("java.lang.ProcessBuilder")).transform(with(Checks.Program.class, method("start")));
        a = a.type(type("java.io.FileInputStream", "java.io.FileOutputStream", "java.io.RandomAccessFile"))
            .transform(with(Checks.FirstFile.class, ElementMatcherTypes.method(isConstructor()).and(takesArgument(0, File.class))));
        a = a.type(type("java.io.File"))
            .transform(with(Checks.ThisFile.class, method("delete", "list", "mkdir").and(takesArguments(0)).or(method("renameTo"))))
            .transform(with(Checks.FirstFile.class, method("renameTo")));
        a = a.type(type("java.nio.file.Files"))
            .transform(with(Checks.FirstFile.class, method("newByteChannel", "newInputStream", "newOutputStream", "newDirectoryStream", "createDirectory",
                "delete", "deleteIfExists", "copy", "move").and(takesArgument(0, Path.class))))
            .transform(with(Checks.SecondFile.class, method("copy", "move").and(takesArgument(1, Path.class))));
        a = a.type(type("java.nio.channels.FileChannel")).transform(with(Checks.FirstFile.class, method("open").and(takesArgument(0, Path.class))));
        a = a.type(type("java.net.URL")).transform(with(Checks.Url.class, method("openConnection")));
        a = a.type(type("java.net.Socket", "sun.nio.ch.SocketChannelImpl"))
            .transform(with(Checks.Connect.class, method("connect").and(takesArgument(0, SocketAddress.class))));
        a = a.type(type("javax.naming.InitialContext")).transform(with(Checks.Lookup.class, method("lookup").and(takesArgument(0, String.class))));

        // Templates and stored objects
        a = a.type(type("freemarker.template.Template"))
            .transform(with(Checks.Template2.class, ElementMatcherTypes.method(isConstructor()).and(takesArgument(2, Reader.class))));
        a = a.type(type("org.apache.velocity.runtime.RuntimeInstance")).transform(with(Checks.Template3.class, method("evaluate").and(takesArguments(4))));
        a = a.type(type("org.thymeleaf.TemplateEngine", "org.springframework.expression.common.TemplateAwareExpressionParser", "ognl.Ognl"))
            .transform(with(Checks.Template0.class, method("process", "parseExpression").and(takesArgument(0, String.class))));
        a = a.type(type("org.apache.el.ExpressionFactoryImpl", "com.sun.el.ExpressionFactoryImpl"))
            .transform(with(Checks.Template1.class, method("createValueExpression", "createMethodExpression").and(takesArgument(1, String.class))));
        a = a.type(type("java.io.ObjectInputStream")).transform(with(Checks.JavaClass.class, method("readClassDescriptor").and(takesArguments(0))));
        a = a.type(type("org.yaml.snakeyaml.Yaml")).transform(with(Checks.Yaml.class, method("load", "loadAs", "loadAll").and(takesArgument(0, String.class))));

        // Work that a request hands to other threads
        a = a.type(type("java.util.concurrent.ThreadPoolExecutor")).transform(with(Checks.CarryRunnable.class, method("execute")));
        a = a.type(type("java.util.concurrent.AbstractExecutorService"))
            .transform(with(Checks.CarryRunnable.class, method("newTaskFor").and(takesArgument(0, Runnable.class))))
            .transform(with(Checks.CarryCallable.class, method("newTaskFor").and(takesArgument(0, Callable.class))));
        a = a.type(type("java.util.concurrent.CompletableFuture"))
            .transform(with(Checks.CarrySupplier1.class, method("asyncSupplyStage").and(takesArgument(1, Supplier.class))))
            .transform(with(Checks.CarryRunnable1.class, method("asyncRunStage").and(takesArgument(1, Runnable.class))));
        a.installOn(inst);
    }
}
