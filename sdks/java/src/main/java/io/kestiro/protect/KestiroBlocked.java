// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.protect;

/** Thrown by a dangerous call that must not happen. The request it belongs to is answered with 403. */
public final class KestiroBlocked extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final String reference;

    KestiroBlocked(String reference) {
        super("This request was blocked. Reference: " + reference);
        this.reference = reference;
    }

    /** The id of the event in Kestiro. */
    public String reference() {
        return reference;
    }
}
