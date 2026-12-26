// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"net"
	"net/http"
	"strings"
)

// LocalOnly serves h only to requests that come from this machine and name
// this machine in the Host header. The status page and the live event
// stream use it: listening on 127.0.0.1 alone is not enough, because a web
// page the user opens could point its own host name at 127.0.0.1 (DNS
// rebinding) and read the events from the browser.
func LocalOnly(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLocal(hostOnly(r.RemoteAddr)) || !localHostName(r.Host) {
			http.Error(w, "This address answers requests from this machine only.", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// localHostName reports whether a Host header names this machine
// (localhost or a loopback address, with or without a port).
func localHostName(host string) bool {
	h := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h = hh
	}
	h = strings.TrimSuffix(strings.Trim(h, "[]"), ".")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
