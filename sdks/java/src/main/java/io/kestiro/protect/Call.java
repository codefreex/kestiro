// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.protect;

import java.util.Collections;
import java.util.List;

/** One dangerous call the app is about to make. */
final class Call {
    final String kind; // sql, shell, file, web, deserialize or template
    final String text;
    List<String> args = Collections.emptyList();
    String dialect = "";
    String platform = "";
    String format = "";
    List<String> resolved = Collections.emptyList();
    List<String> allowHosts = Collections.emptyList();

    Call(String kind, String text) {
        this.kind = kind;
        this.text = text == null ? "" : text;
    }
}
