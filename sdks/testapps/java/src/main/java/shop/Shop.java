// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package shop;

import com.fasterxml.jackson.databind.ObjectMapper;
import freemarker.template.Configuration;
import freemarker.template.Template;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.StringWriter;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.Base64;
import java.util.Map;
import java.util.StringJoiner;
import javax.sql.DataSource;

/** What a careless shop does with request values. prove.py attacks it. */
final class Shop {
    static final ObjectMapper JSON = new ObjectMapper();
    private final DataSource db;
    private final HttpClient web = HttpClient.newHttpClient();
    private final Configuration pages = new Configuration(Configuration.VERSION_2_3_33);

    Shop(DataSource db) {
        this.db = db;
    }

    String run(String what, Map<String, String> q) throws Exception {
        switch (what) {
            case "hello": return "Hello " + q.get("name");
            case "items": return rows("SELECT name FROM items WHERE id = " + q.get("id"));
            case "find": return rows("SELECT name FROM items WHERE name = ?", q.get("name"));
            case "ping": return new String(new ProcessBuilder("sh", "-c", "echo pinging " + q.get("host")).start().getInputStream().readAllBytes());
            case "file": return Files.readString(Path.of(System.getenv("DOCS") + "/" + q.get("name")));
            case "fetch": return web.send(HttpRequest.newBuilder(URI.create(q.get("url"))).build(), HttpResponse.BodyHandlers.ofString()).body();
            case "partners": return new String(((HttpURLConnection) URI.create(System.getenv("INSIDE") + "/partners").toURL().openConnection()).getInputStream().readAllBytes());
            case "greet": {
                StringWriter w = new StringWriter();
                new Template("greet", "Hello " + q.get("name"), pages).process(Map.of(), w);
                return w.toString();
            }
            case "load": return new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(q.get("data")))).readObject().toString();
            case "note": return "saved " + q.get("text").length();
            default: throw new IOException("no such page");
        }
    }

    private String rows(String sql, String... args) throws Exception {
        try (Connection c = db.getConnection(); PreparedStatement s = c.prepareStatement(sql)) {
            for (int i = 0; i < args.length; i++) s.setString(i + 1, args[i]);
            StringJoiner out = new StringJoiner("\n");
            try (ResultSet r = s.executeQuery()) {
                while (r.next()) out.add(r.getString(1));
            }
            return out.toString();
        }
    }
}
