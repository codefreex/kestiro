// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package shop;

import com.zaxxer.hikari.HikariDataSource;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectOutputStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.apache.catalina.startup.Tomcat;
import org.apache.commons.collections.Transformer;
import org.apache.commons.collections.functors.ChainedTransformer;
import org.apache.commons.collections.functors.ConstantTransformer;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** The same shop as a servlet on Tomcat, and as a Spring Boot app. */
@SpringBootApplication
@RestController
public class Main {
    public static void main(String[] args) throws Exception {
        if (args.length > 0) {
            payloads(Path.of(args[0]));
        } else if ("servlet".equals(System.getenv("FRAMEWORK"))) {
            servlet();
        } else {
            SpringApplication.run(Main.class, "--server.port=8000", "--logging.level.root=WARN");
        }
    }

    /** An object of the library that attacks are built from. This one does nothing. */
    private static void payloads(Path dir) throws IOException {
        Files.createDirectories(dir);
        save(dir.resolve("attack"), new ChainedTransformer(new Transformer[] {new ConstantTransformer("harmless")}));
        save(dir.resolve("ordinary"), new HashMap<>(Map.of("a", 1, "b", 2)));
    }

    private static void save(Path p, Object o) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        try (ObjectOutputStream w = new ObjectOutputStream(b)) {
            w.writeObject(o);
        }
        Files.writeString(p, Base64.getEncoder().encodeToString(b.toByteArray()));
    }

    @Bean
    HikariDataSource dataSource() {
        URI u = URI.create(System.getenv("DATABASE_URL"));
        HikariDataSource d = new HikariDataSource();
        d.setJdbcUrl("jdbc:postgresql://" + u.getHost() + ":" + (u.getPort() < 0 ? 5432 : u.getPort()) + u.getPath());
        d.setDriverClassName("org.postgresql.Driver");
        d.setUsername(u.getUserInfo().split(":")[0]);
        d.setPassword(u.getUserInfo().split(":")[1]);
        d.setMaximumPoolSize(8);
        return d;
    }

    @org.springframework.beans.factory.annotation.Autowired
    private org.springframework.beans.factory.ObjectProvider<HikariDataSource> db;
    private Shop shop;

    @RequestMapping(value = "/{what}", produces = MediaType.TEXT_PLAIN_VALUE)
    String page(@PathVariable String what, @RequestParam Map<String, String> q, @RequestBody(required = false) String body,
            HttpServletRequest rq) throws Exception {
        if (shop == null) shop = new Shop(db.getObject());
        Map<String, String> all = new HashMap<>(q);
        if (String.valueOf(rq.getContentType()).contains("json")) all.putAll(json(body));
        return shop.run(what, all);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, String> json(String s) throws IOException {
        return Shop.JSON.readValue(s, Map.class);
    }

    private static void servlet() throws Exception {
        Shop shop = new Shop(new Main().dataSource());
        Tomcat t = new Tomcat();
        t.setBaseDir(Files.createTempDirectory("shop").toString());
        t.setPort(8000);
        t.getConnector();
        var ctx = t.addContext("", null);
        Tomcat.addServlet(ctx, "shop", new HttpServlet() {
            @Override
            protected void service(HttpServletRequest q, HttpServletResponse r) throws IOException {
                try {
                    Map<String, String> all = new HashMap<>();
                    if (String.valueOf(q.getContentType()).contains("json")) all.putAll(json(new String(q.getInputStream().readAllBytes(), "UTF-8")));
                    for (String k : List.copyOf(q.getParameterMap().keySet())) all.put(k, q.getParameter(k));
                    String out = shop.run(q.getPathInfo() == null ? q.getServletPath().substring(1) : q.getPathInfo().substring(1), all);
                    r.setContentType("text/plain;charset=utf-8");
                    r.getWriter().write(out);
                } catch (IOException | RuntimeException e) {
                    throw e;
                } catch (Exception e) {
                    throw new IOException(e);
                }
            }
        });
        ctx.addServletMappingDecoded("/*", "shop");
        t.start();
        t.getServer().await();
    }
}
