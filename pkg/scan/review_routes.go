// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"fmt"
	"slices"
	"strings"

	"github.com/codefreex/kestiro/pkg/scan/access"
)

// Flaws in the logic of an application (DET-016) rarely show in one file: a
// route is wrong because the others that use the same records ask for more. So
// the model review gets, with each batch of code, the routes in it, what each
// asks of the caller, the records it uses and the other routes that use them.

const (
	maxRouteFacts  = 8000 // characters for each batch
	maxFieldsShown = 24
	maxOtherRoutes = 12
)

const routeQuestions = `Use this to look for flaws in the logic of the application, also where no single line looks wrong:
- a record chosen by an id from the request and not held against the signed-in user, or against the record it belongs to
- a route that asks less of the caller than the other routes for the same records, or a role that is checked in one place and not in another
- a price, total, discount, balance, role, status or owner taken from the request instead of worked out on the server
- a step that can be skipped, repeated or done out of order: paying, redeeming a coupon, refunding, approving
- a check and the change that depends on it done apart, without a transaction, a lock or a condition in the change, so that two requests at once both pass

`

// routeFacts describes the routes in some files. It is empty when none of the
// files holds a route.
func routeFacts(routes []access.Route, records []access.Record, files []string) string {
	in := map[string]bool{}
	for _, f := range files {
		in[f] = true
	}
	var b strings.Builder
	var used []string
	left := 0
	for _, r := range routes {
		if !in[r.File] {
			continue
		}
		l := routeLine(r)
		if b.Len()+len(l) > maxRouteFacts/2 {
			left++
			continue
		}
		b.WriteString(l)
		for _, n := range slices.Concat(r.Reads, r.Writes) {
			if !slices.Contains(used, n) {
				used = append(used, n)
			}
		}
	}
	if b.Len() == 0 {
		return ""
	}
	if left > 0 {
		fmt.Fprintf(&b, "- and %d more\n", left)
	}
	slices.Sort(used)
	var recs strings.Builder
	for _, n := range used {
		if l := recordLines(n, routes, records, in); l != "" && b.Len()+recs.Len()+len(l) <= maxRouteFacts {
			recs.WriteString(l)
		}
	}
	out := "Routes in these files, as the built-in checks understood them. They can be wrong, the code decides:\n" + b.String()
	if recs.Len() > 0 {
		out += "Stored records they use:\n" + recs.String()
	}
	return out + routeQuestions
}

func routeLine(r access.Route) string {
	parts := []string{"anyone can call it"}
	switch {
	case r.Role:
		parts[0] = "needs a role"
	case r.SignIn:
		parts[0] = "needs a signed-in user"
	}
	if r.Owner {
		parts = append(parts, "limited to the caller's own records")
	}
	if len(r.Checks) > 0 {
		parts = append(parts, "checks in front: "+strings.Join(r.Checks, ", "))
	}
	if len(r.Reads) > 0 {
		parts = append(parts, "reads "+strings.Join(r.Reads, ", "))
	}
	if len(r.Writes) > 0 {
		parts = append(parts, "changes "+strings.Join(r.Writes, ", "))
	}
	return "- " + oneLine(r.Name()) + " (" + r.File + ":" + itoa(r.Line) + "): " + oneLine(strings.Join(parts, "; ")) + "\n"
}

// recordLines describes one kind of record: its fields, whose it is, and the
// routes in other files that use it.
func recordLines(name string, routes []access.Route, records []access.Record, in map[string]bool) string {
	var b strings.Builder
	for _, r := range records {
		if r.Name != name {
			continue
		}
		fields := r.Fields
		more := ""
		if len(fields) > maxFieldsShown {
			fields, more = fields[:maxFieldsShown], ", ..."
		}
		b.WriteString(": fields " + strings.Join(fields, ", ") + more)
		if r.Owner != "" {
			b.WriteString("; belongs to " + r.Owner)
		}
	}
	n := 0
	for _, r := range routes {
		if in[r.File] || !slices.Contains(r.Reads, name) && !slices.Contains(r.Writes, name) {
			continue
		}
		if n++; n > maxOtherRoutes {
			continue
		}
		b.WriteString("\n  also used by " + strings.TrimPrefix(strings.TrimSuffix(routeLine(r), "\n"), "- "))
	}
	if n > maxOtherRoutes {
		fmt.Fprintf(&b, "\n  and by %d more", n-maxOtherRoutes)
	}
	if b.Len() == 0 {
		return ""
	}
	return "- " + name + b.String() + "\n"
}

// oneLine keeps a name from the code on its own line.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 400 {
		return string(r[:400]) + "..."
	}
	return s
}
