// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.protect;

/** A rule that matched. */
final class Hit {
    String rule;
    String category;
    String severity;
    String title;
    String where = "";
    String name = "";
    String sample = "";
    boolean monitorOnly;
    String tempRule = "";

    Hit(String rule, String category, String severity, String title, boolean monitorOnly) {
        this.rule = rule;
        this.category = category;
        this.severity = severity;
        this.title = title;
        this.monitorOnly = monitorOnly;
    }

    Hit at(Input in, String sample) {
        where = in.where;
        name = in.name;
        this.sample = Text.clip(sample, 200);
        return this;
    }
}
