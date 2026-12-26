// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.protect;

/** One value taken from a request. */
final class Input {
    /** path, query, query_name, form, json, multipart, multipart_filename, cookie, header or body. */
    final String where;
    final String name;
    final String value;

    Input(String where, String name, String value) {
        this.where = where;
        this.name = name == null ? "" : name;
        this.value = value == null ? "" : value;
    }
}
