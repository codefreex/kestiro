// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"
	"sync"
	"time"
)

// SessionCookie is the name of the session cookie before the console knows
// its port. Once it listens, the name carries the port (kestiro_session_7420)
// so two consoles on one computer do not replace each other's session.
const SessionCookie = "kestiro_session"

// SessionHeader carries the second half of a session: a secret the console
// page keeps in its own storage and sends on every API request. Browsers send
// cookies for 127.0.0.1 to every port, so another program listening on
// 127.0.0.1 would receive the session cookie; it never sees this secret,
// because page storage is kept per port.
const SessionHeader = "X-Kestiro-Session"

// sessionTTL is how long a browser session lasts (Max-Age=43200).
const sessionTTL = 12 * time.Hour

// session is one signed-in browser: when it ends and the digest of the
// secret it must send in SessionHeader.
type session struct {
	exp  time.Time
	bind [32]byte
}

// authState holds the one-time login token and the browser sessions. Only
// SHA-256 digests are kept, so a memory dump of the map does not hand out a
// usable token, and comparisons are constant time.
type authState struct {
	mu       sync.Mutex
	now      func() time.Time
	ttl      time.Duration
	token    [32]byte // digest of the one-time token
	hasToken bool
	issued   time.Time
	cookie   string
	sessions map[[32]byte]session // digest of the cookie value -> session
}

func newAuthState(now func() time.Time, ttl time.Duration) *authState {
	return &authState{now: now, ttl: ttl, cookie: SessionCookie, sessions: map[[32]byte]session{}}
}

// cookieName is the session cookie's name for this console.
func (a *authState) cookieName() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cookie
}

func (a *authState) setCookieName(n string) {
	a.mu.Lock()
	a.cookie = n
	a.mu.Unlock()
}

func randomToken() string {
	b := make([]byte, 32) // 256 bits
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// issue makes a new one-time token; an older unused one stops working.
func (a *authState) issue() string {
	t := randomToken()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.token = sha256.Sum256([]byte(t))
	a.hasToken = true
	a.issued = a.now()
	return t
}

// exchange burns the one-time token and returns a new session: the cookie
// value and the secret for SessionHeader. It fails when the token is wrong,
// used or expired. A wrong guess does not burn the real token (it has 256
// bits; guessing is hopeless).
func (a *authState) exchange(token string) (sid, bind string, ok bool) {
	d := sha256.Sum256([]byte(token))
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.hasToken {
		return "", "", false
	}
	if a.now().Sub(a.issued) > a.ttl {
		a.hasToken = false
		return "", "", false
	}
	if subtle.ConstantTimeCompare(d[:], a.token[:]) != 1 {
		return "", "", false
	}
	a.hasToken = false // single use
	a.token = [32]byte{}
	sid, bind = randomToken(), randomToken()
	a.sessions[sha256.Sum256([]byte(sid))] = session{exp: a.now().Add(sessionTTL), bind: sha256.Sum256([]byte(bind))}
	return sid, bind, true
}

// valid reports whether r carries a live session: the cookie and, unless
// cookieOnly, the matching SessionHeader. cookieOnly is for the event
// stream, which the browser opens with EventSource (it cannot add headers).
func (a *authState) valid(r *http.Request, cookieOnly bool) bool {
	name := a.cookieName()
	c, err := r.Cookie(name)
	if err != nil || c.Value == "" {
		return false
	}
	d := sha256.Sum256([]byte(c.Value))
	a.mu.Lock()
	defer a.mu.Unlock()
	ss, ok := a.sessions[d]
	if !ok {
		return false
	}
	if a.now().After(ss.exp) {
		delete(a.sessions, d)
		return false
	}
	if cookieOnly {
		return true
	}
	h := sha256.Sum256([]byte(r.Header.Get(SessionHeader)))
	return subtle.ConstantTimeCompare(h[:], ss.bind[:]) == 1
}

// end removes the session of r.
func (a *authState) end(r *http.Request) {
	c, err := r.Cookie(a.cookieName())
	if err != nil {
		return
	}
	d := sha256.Sum256([]byte(c.Value))
	a.mu.Lock()
	delete(a.sessions, d)
	a.mu.Unlock()
}

// POST /auth/session
func (s *Server) hCreateSession(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	tok := strings.TrimSpace(body.Token)
	if len(tok) < 16 {
		writeProblem(w, r, problemf("unauthorized", "This link is not valid. Run kestiro ui again and open the new link."))
		return
	}
	sid, bind, ok := s.auth.exchange(tok)
	if !ok {
		s.logf("a sign-in link was refused (used, expired or wrong)")
		writeProblem(w, r, problemf("unauthorized", "This link was already used or has expired. Run kestiro ui again and open the new link."))
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: s.auth.cookieName(), Value: sid, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL / time.Second),
	})
	// The page keeps this and sends it back on every request (see
	// SessionHeader); the cookie alone does not open the API.
	w.Header().Set(SessionHeader, bind)
	s.audit(r, "auth.session_created", "Signed in to the console", nil)
	w.WriteHeader(http.StatusNoContent)
}

// DELETE /auth/session
func (s *Server) hDeleteSession(w http.ResponseWriter, r *http.Request) {
	s.auth.end(r)
	http.SetCookie(w, &http.Cookie{Name: s.auth.cookieName(), Value: "", Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	w.WriteHeader(http.StatusNoContent)
}
