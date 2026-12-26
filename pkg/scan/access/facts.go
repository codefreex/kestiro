// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import "fmt"

// place is a position in the source.
type place struct {
	file *file
	line int32
	name string // the check or value found there
}

func (p place) String() string {
	if p.file == nil {
		return p.name
	}
	return fmt.Sprintf("%s:%d", p.file.path, p.line)
}

type factKind uint8

const (
	fSignIn factKind = iota + 1 // the caller is signed in
	fRole                       // the caller has a special role
	fOwn                        // op's record belongs to the caller
	fSelf                       // request field key names the caller
	fAuthz                      // a permission check that cannot be looked into
	fCSRF                       // the request comes from the site's own page
	fSig                        // the sender signed the request
	fProof                      // the caller knows a secret: password, code, reset link
	fRange                      // request field key was compared with a number
	fType                       // the file type was compared with a list of allowed types
	fFresh                      // an expiry time was checked
	fAnon                       // the caller is signed out
	fSaid                       // the request itself says that the caller has a special role
	fHere                       // the caller has a special role in one organization: op is his membership
	fClaim                      // he is signed in by a token whose signature nobody checked
	fNames                      // the name of a field in the request is one of a list (+), is none of it (-), or was looked up in some way (?)
)

// fact is something known to be true at a point of a handler.
type fact struct {
	k   factKind
	op  *dataOp
	key string
	at  place
}

type facts []fact

func (fs facts) has(k factKind) bool {
	for i := range fs {
		if fs[i].k == k {
			return true
		}
	}
	return false
}

func (fs facts) get(k factKind) *fact {
	for i := range fs {
		if fs[i].k == k {
			return &fs[i]
		}
	}
	return nil
}

// known: more says only that the caller is signed in, and that was clear
// before.
func (fs facts) known(more facts) bool {
	for _, f := range more {
		if f.k != fSignIn || !fs.has(f.k) {
			return false
		}
	}
	return len(more) > 0
}

func (fs facts) hasFact(f fact) bool {
	for i := range fs {
		if fs[i].k == f.k && fs[i].op == f.op && fs[i].key == f.key {
			return true
		}
	}
	return false
}

func (fs facts) self(key string) bool {
	for i := range fs {
		if fs[i].k == fSelf && plain(fs[i].key) == plain(key) {
			return true
		}
	}
	return false
}

func (fs facts) owns(op *dataOp) bool {
	for i := range fs {
		if fs[i].k == fOwn && fs[i].op == op {
			return true
		}
	}
	return false
}

// and joins facts that hold together.
func (fs facts) and(more facts) facts {
	if len(more) == 0 {
		return fs
	}
	if len(fs) == 0 {
		return more
	}
	out := fs[:len(fs):len(fs)]
	for _, f := range more {
		if !out.hasFact(f) {
			out = append(out, f)
		}
	}
	return out
}

// meet keeps the facts that hold on both of two paths.
func meet(a, b facts) facts {
	var out facts
	for _, f := range a {
		if b.hasFact(f) {
			out = append(out, f)
		}
	}
	if fa, fb := a.allowed(), b.allowed(); fa != nil && fb != nil && out.allowed() == nil {
		// Administrators on one path, owners on the other: a permission was
		// checked either way.
		at := fa.at
		if at.name == "" {
			at = fb.at
		}
		out = append(out, fact{k: fAuthz, at: at})
		if !out.has(fSignIn) {
			out = append(out, fact{k: fSignIn, at: at})
		}
	}
	if f := a.get(fClaim); out.has(fSignIn) && !out.has(fClaim) { // one of two ways in is open: the weaker one counts
		if f == nil {
			f = b.get(fClaim)
		}
		if f != nil {
			out = append(out, *f)
		}
	}
	return out
}

// allowed is the first fact that says the caller may do this.
func (fs facts) allowed() *fact {
	for i := range fs {
		switch fs[i].k {
		case fRole, fOwn, fSelf, fAuthz:
			return &fs[i]
		}
	}
	return nil
}

// either is used for "a or b": when both sides are checks, one of them has
// passed, and that is what the code asks for.
func either(a, b facts) facts {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	return a.and(b)
}
