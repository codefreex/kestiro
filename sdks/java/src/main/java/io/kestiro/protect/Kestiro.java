// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.protect;

/** What an app may call itself. The library needs none of it. */
public final class Kestiro {
    private Kestiro() {}

    /** Names the signed-in user in the events of this request. */
    public static void setUser(String user) {
        Request rq = Hooks.current();
        if (rq != null && user != null) rq.user = Text.clip(user, 200);
    }

    /** Whether Stop agents is on. */
    public static boolean stopped() {
        Hooks h = Hooks.installed;
        return h != null && h.protector.config().stopped;
    }
}
