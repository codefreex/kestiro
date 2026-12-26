// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/router/config"
)

// ProviderKeyRequest is the body of PUT /settings/models/providers/{provider}/key.
// The key is stored in the system keychain (or the encrypted key file) and is
// never written to a log, the audit trail or a response.
type ProviderKeyRequest struct {
	Key string `json:"key"`
}

var providerIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_\-]{0,63}$`)

// PUT /settings/models/providers/{provider}/key: the console's "Connect a
// model" (the same as kestiro models connect <provider> in a terminal).
// Person-only: an agent session can never store a key.
func (s *Server) hPutProviderKey(w http.ResponseWriter, r *http.Request) {
	name := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	if !providerIDRe.MatchString(name) || name == router.KestiroProvider {
		writeProblem(w, r, invalidField("provider", "Choose one of the services listed in Settings, Models."))
		return
	}
	var body ProviderKeyRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	key := strings.TrimSpace(body.Key)
	switch {
	case key == "":
		writeProblem(w, r, invalidField("key", "Paste your key."))
		return
	case strings.ContainsAny(key, "\r\n\t "):
		writeProblem(w, r, invalidField("key", "The key has spaces or line breaks in it. Paste only the key."))
		return
	case len(key) > 4096:
		writeProblem(w, r, invalidField("key", "That is too long to be a key. Paste only the key."))
		return
	}
	cfg, err := s.loadConfig()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	builtin := false
	for _, b := range config.BuiltinProviders {
		builtin = builtin || b == name
	}
	if _, configured := cfg.Providers[name]; !builtin && !configured {
		writeProblem(w, r, invalidField("provider", "Kestiro does not know "+name+". Add it from a terminal: kestiro models connect "+name+" --base-url <address>."))
		return
	}
	spec, err := router.ResolveSpec(cfg, name)
	if err != nil {
		writeProblem(w, r, invalidField("provider", "Kestiro does not know "+name+"."))
		return
	}
	if !spec.NeedsKey {
		writeProblem(w, r, invalidField("provider", "This one runs without a key. Choose a model instead."))
		return
	}
	// A key is never sent in the clear to a server that is not on this
	// computer or network (the same rule the model calls follow).
	if spec.KeyInClear() {
		writeProblem(w, r, problemf("invalid", "%s uses plain http and is not on this computer, so Kestiro will not send a key there. Use an https address in Settings.", name))
		return
	}
	ks, err := s.keyStore(r.Context(), cfg)
	if err == nil {
		err = ks.Set(router.KeyName(name), key)
	}
	if err != nil {
		var ce *core.ExitError
		msg := "Kestiro could not store the key on this computer. Connect from a terminal instead: kestiro models connect " + name + "."
		if errors.As(err, &ce) && ce.Code == core.ExitUsage {
			writeProblem(w, r, invalidField("key", "That does not look like a key. Paste only the key."))
			return
		}
		s.logf("store model key for %s: the key store refused it", name)
		writeProblem(w, r, problemf("engine_unavailable", "%s", msg))
		return
	}
	s.audit(r, "settings.models.key", "Stored a key for "+name, map[string]any{"provider": name, "stored_in": ks.Backend()})
	ms, err := s.modelSettings(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ms)
}
