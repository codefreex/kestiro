// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package redact

import (
	"net/netip"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Personal data kinds besides e-mail addresses and card numbers.
const (
	KindPhone      Kind = "phone"
	KindName       Kind = "name"
	KindNationalID Kind = "national_id"
	KindBank       Kind = "bank_account"
	KindPersonal   Kind = "personal"
)

// Personal reports whether k is personal data rather than a credential.
func (k Kind) Personal() bool {
	switch k {
	case KindEmail, KindCard, KindPhone, KindName, KindNationalID, KindBank, KindPersonal:
		return true
	}
	return false
}

// Network reports whether k is an address of a machine.
func (k Kind) Network() bool { return k == KindIPv4 }

// Secret reports whether k is a credential.
func (k Kind) Secret() bool { return !k.Personal() && !k.Network() }

const (
	nameWord  = `\p{Lu}[\p{L}'’\-]*\.?`
	nameLink  = `(?:(?:de|del|der|den|di|da|van|von|bin|ibn|al|el|la|le|du|dos)[ \t]+){0,2}`
	nameWords = nameWord + `(?:[ \t]+` + nameLink + nameWord + `){0,3}`
	nameLabel = `(?i:\b(?:full|first|last|given|family|middle|maiden|legal|customer|client|patient|employee|contact|holder|card[ _\-]?holder|account[ _\-]?holder|account[ _\-]?owner|recipient|beneficiary|passenger|guest|student|guardian|spouse|author|sender|signatory|emergency[ _\-]?contact|next[ _\-]?of[ _\-]?kin)[ _\-]?name|\bsurname|\bforename|\bcard[ _\-]?holder|\bbeneficiary|\bnext of kin)`
)

// nameStarts are the first words of nameLabel.
var nameStarts = []string{"full", "first", "last", "given", "family", "middle", "maiden", "legal", "customer", "client", "patient", "employee", "contact",
	"holder", "card", "account", "recipient", "beneficiary", "passenger", "guest", "student", "guardian", "spouse", "author", "sender", "signatory",
	"emergency", "next", "surname", "forename"}

var (
	ipv6Re = within(`(?i)[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:(?:\d{1,3}\.){3}\d{1,3})?`, 0, ":")

	// +<country code> and groups: +44 20 7946 0958, +1 (415) 555-2671.
	phoneIntl = within(`\+\d{1,3}[ .\-]?(?:\(\d{1,4}\)[ .\-]?)?\d{1,5}(?:[ .\-]?\d{2,5}){1,4}`, 4, "+")
	// North American numbers with their area code: (415) 555-2671.
	phoneNANP = within(`(?:1[ .\-])?(?:\([2-9]\d{2}\)[ ]?|[2-9]\d{2}[ .\-])[2-9]\d{2}[ .\-]\d{4}`, 10, "")
	// National numbers with a leading zero, written in groups: 020 7946 0958.
	phoneZero = within(`0[1-9]\d{0,3}[ \-]\d{3,4}[ \-]\d{3,4}`, 8, "0")
	// Any number the text itself calls a phone number.
	phoneNamed = starting(`(?i)\b(?:phone|mobile|telephone|tel|cell|cellphone|fax|whats[ _\-]?app|landline|msisdn)(?:[ _\-]?(?:number|num|no|nr))?\b\.?["'\x60]?\s*[:=]\s*["'\x60]?(\+?\(?\d[\d \-().]{5,18}\d)`, "phone", "mobile", "tel", "cell", "fax", "whats", "landline", "msisdn")

	ssnRe = within(`\d{3}-\d{2}-\d{4}`, 9, "-")
	// IBAN, with or without spaces between groups of four.
	ibanRe = within(`[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?`, 2, "")

	nameQuoted = starting(nameLabel+`["'\x60]?\s*(?::|=>|=)\s*["'\x60]([\p{L}][^"\x60\n\r<>{}$%]{0,60}?)["'\x60]`, nameStarts...)
	nameBare   = starting(nameLabel+`\s*[:=][ \t]*(`+nameWords+`)`, nameStarts...)
	// People named by their role: "Customer: Zorah Quill", "Dear Zorah Quill,".
	nameRole  = starting(`(?:(?i:\b(?:customer|patient|client|employee|contact|attn|attention|passenger|guest|billed to|bill to|ship to|deliver to|prepared for|signed by|cardholder|insured|claimant|borrower))\s*:[ \t]*|\bDear[ \t]+)(\p{Lu}[\p{L}'’\-]+(?:[ \t]+\p{Lu}\.)?(?:[ \t]+`+nameLink+`\p{Lu}[\p{L}'’\-]+){1,2})`, "customer", "patient", "client", "employee", "contact", "att", "passenger", "guest", "bill", "ship", "deliver", "prepared", "signed", "cardholder", "insured", "claimant", "borrower", "dear")
	nameTitle = starting(`\b(?:Mr|Mrs|Ms|Mx|Dr|Prof|Herr|Frau|Señor|Señora|Monsieur|Madame|Shri|Smt)\.?[ \t]+(\p{Lu}[\p{L}'’\-]+(?:[ \t]+\p{Lu}\.)?(?:[ \t]+\p{Lu}[\p{L}'’\-]+){0,2})`, "mr", "ms", "mx", "dr", "prof", "herr", "frau", "señor", "monsieur", "madame", "shri", "smt")
)

// personal finds personal data that the pattern list misses: phone numbers,
// people's names, national identity and bank account numbers.
func personal(t *text, skip map[Kind]bool) []Match {
	var ms []Match
	add := func(k Kind, a, b int) {
		if !skip[k] && b > a {
			ms = append(ms, Match{Kind: k, Start: a, End: b})
		}
	}
	if strings.ContainsAny(t.s, "0123456789") {
		numbers(t, skip, add)
	}
	if !skip[KindName] {
		names(t, add)
		tables(t.s, add)
	}
	return ms
}

// numbers finds phone, national identity and bank account numbers.
func numbers(t *text, skip map[Kind]bool, add func(Kind, int, int)) {
	s := t.s
	if !skip[KindPhone] {
		if strings.IndexByte(s, '+') >= 0 {
			for _, l := range phoneIntl.all(t) {
				if intlPhone(s, l[0], l[1]) {
					add(KindPhone, l[0], l[1])
				}
			}
		}
		for _, l := range phoneNANP.all(t) {
			if standsAlone(s, l[0], l[1]) {
				add(KindPhone, l[0], l[1])
			}
		}
		for _, l := range phoneZero.all(t) {
			v := s[l[0]:l[1]]
			if n := countDigits(v); (n == 10 || n == 11) && standsAlone(s, l[0], l[1]) {
				add(KindPhone, l[0], l[1])
			}
		}
		if holds(t.lower, []string{"phone", "mobile", "tel", "cell", "fax", "whats", "landline", "msisdn"}) {
			for _, l := range phoneNamed.all(t) {
				if n := countDigits(s[l[2]:l[3]]); n >= 7 && n <= 15 {
					add(KindPhone, l[2], l[3])
				}
			}
		}
	}
	if !skip[KindNationalID] {
		for _, l := range ssnRe.all(t) {
			if standsAlone(s, l[0], l[1]) && ssnValid(s[l[0]:l[1]]) {
				add(KindNationalID, l[0], l[1])
			}
		}
	}
	if !skip[KindBank] {
		for _, l := range ibanRe.all(t) {
			if l[0] > 0 && isWord(s[l[0]-1]) {
				continue
			}
			if e := ibanEnd(s, l[0], l[1]); e > 0 {
				add(KindBank, l[0], e)
			}
		}
	}
}

// names finds people's names by their label, title, role or first name.
func names(t *text, add func(Kind, int, int)) {
	if holds(t.lower, []string{"name", "holder", "beneficiary", "kin"}) {
		labelledNames(t, add)
	}
	if holds(t.lower, []string{":", "dear"}) {
		titledNames(t, nameRole, add)
	}
	if holds(t.s, []string{"Mr", "Ms", "Mx", "Dr", "Prof", "Herr", "Frau", "Señor", "Monsieur", "Madame", "Shri", "Smt"}) {
		titledNames(t, nameTitle, add)
	}
	knownNames(t.s, add)
}

func labelledNames(t *text, add func(Kind, int, int)) {
	s := t.s
	for _, l := range nameQuoted.all(t) {
		if nameValue(s[l[2]:l[3]]) {
			add(KindName, l[2], l[3])
		}
	}
	for _, l := range nameBare.all(t) {
		// firstName: String(...), first_name = Column.of: code, not a name.
		if l[3] < len(s) && strings.IndexByte("([<!?|&_0123456789", s[l[3]]) >= 0 {
			continue
		}
		if l[3]+1 < len(s) && s[l[3]] == '.' && isWord(s[l[3]+1]) || s[l[3]-1] == '.' && l[3] < len(s) && isWord(s[l[3]]) {
			continue
		}
		if e := personEnd(s[l[2]:l[3]]); e > 0 && nameValue(s[l[2]:l[2]+e]) {
			add(KindName, l[2], l[2]+e)
		}
	}
}

func titledNames(t *text, p *search, add func(Kind, int, int)) {
	s := t.s
	for _, l := range p.all(t) {
		if l[3] < len(s) && (s[l[3]] == '_' || s[l[3]] == '(') {
			continue
		}
		if e := personEnd(s[l[2]:l[3]]); e > 0 {
			add(KindName, l[2], l[2]+e)
		}
	}
}

func countDigits(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if isDigit(s[i]) {
			n++
		}
	}
	return n
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isWord(c byte) bool {
	return c == '_' || isDigit(c) || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= utf8.RuneSelf
}

// standsAlone reports whether a number is not part of a longer number, an
// identifier, a version or an address.
func standsAlone(s string, a, b int) bool {
	if a > 0 {
		c := s[a-1]
		if isWord(c) || strings.IndexByte("-./+#$%", c) >= 0 || c == ':' && a > 1 && isDigit(s[a-2]) {
			return false
		}
	}
	if b < len(s) {
		c := s[b]
		if isWord(c) || strings.IndexByte("-./:", c) >= 0 && b+1 < len(s) && isWord(s[b+1]) {
			return false
		}
	}
	return true
}

// intlPhone reports whether a match can be a phone number: 8 to 15 digits
// with a country code that exists.
func intlPhone(s string, a, b int) bool {
	if a > 0 && (isWord(s[a-1]) || strings.IndexByte("+)]", s[a-1]) >= 0) {
		return false // an addition in code, or base64
	}
	if b < len(s) && (isWord(s[b]) || s[b] == '/' || s[b] == '=') {
		return false
	}
	n := countDigits(s[a:b])
	return n >= 8 && n <= 15 && callingCode(s[a+1:b])
}

// callingCode reports whether a number starts with an assigned country
// calling code (ITU-T E.164).
func callingCode(v string) bool {
	d := make([]byte, 0, 2)
	for i := 0; i < len(v) && len(d) < 2; i++ {
		if isDigit(v[i]) {
			d = append(d, v[i])
		}
	}
	if len(d) < 2 || d[0] == '0' {
		return false
	}
	if d[0] == '1' || d[0] == '7' {
		return true
	}
	switch string(d) {
	case "28", "83", "89": // not assigned
		return false
	}
	return true
}

func ssnValid(v string) bool {
	return v[:3] != "000" && v[:3] != "666" && v[0] != '9' && v[4:6] != "00" && v[7:] != "0000"
}

// ibanEnd returns where a valid IBAN (ISO 13616 check digits) that starts
// at a ends, or 0.
func ibanEnd(s string, a, b int) int {
	for e := b; e-a >= 15; e-- {
		if s[e-1] == ' ' || e < len(s) && isWord(s[e]) {
			continue
		}
		raw := strings.ReplaceAll(s[a:e], " ", "")
		if len(raw) < 15 || len(raw) > 34 {
			continue
		}
		rem := 0
		for _, c := range raw[4:] + raw[:4] {
			if c >= '0' && c <= '9' {
				rem = (rem*10 + int(c-'0')) % 97
			} else {
				rem = (rem*100 + int(c-'A') + 10) % 97
			}
		}
		if rem == 1 {
			return e
		}
	}
	return 0
}

// ipv6 finds IPv6 addresses of other machines. They share a kind with IPv4
// addresses.
func ipv6(t *text) []Match {
	s := t.s
	if strings.Count(s, ":") < 2 {
		return nil
	}
	var ms []Match
	for _, l := range ipv6Re.all(t) {
		a, b := l[0], l[1]
		if a > 0 && (isWord(s[a-1]) || s[a-1] == ':' || s[a-1] == '.') || b < len(s) && (isWord(s[b]) || s[b] == ':') {
			continue
		}
		v := strings.ToLower(s[a:b])
		ip, err := netip.ParseAddr(v)
		if err != nil || !ip.Is6() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		groups := 0
		for _, g := range strings.Split(v, ":") {
			if g != "" {
				groups++
			}
		}
		// "dead::beef" and "a::b" are more often code than an address.
		if groups < 3 && !(groups == 2 && len(v) >= 6 && isDigit(v[0])) && !strings.HasPrefix(v, "fe80:") && !strings.HasPrefix(v, "fd") {
			continue
		}
		ms = append(ms, Match{Kind: KindIPv4, Start: a, End: b})
	}
	return ms
}

// nameValue reports whether a value that the text calls a name can be one.
func nameValue(v string) bool {
	words := strings.Fields(v)
	if len(words) == 0 || len(words) > 5 || utf8.RuneCountInString(v) < 2 {
		return false
	}
	upper := false
	for _, w := range words {
		w = strings.Trim(w, ".,")
		if w == "" || notName[strings.ToLower(w)] {
			return false
		}
		for i, r := range w {
			if !unicode.IsLetter(r) && r != '\'' && r != '’' && r != '-' && r != '.' {
				return false
			}
			if i == 0 && (unicode.IsUpper(r) || r > unicode.MaxLatin1 && !unicode.IsLower(r)) {
				upper = true
			}
		}
	}
	return upper
}

// personEnd returns how much of a run of capitalised words is a person's
// name: words that name a place, company or thing end it.
func personEnd(v string) int {
	end := 0
	for i := 0; i < len(v); {
		for i < len(v) && (v[i] == ' ' || v[i] == '\t') {
			i++
		}
		j := i
		for j < len(v) && v[j] != ' ' && v[j] != '\t' {
			j++
		}
		if w := strings.ToLower(strings.Trim(v[i:j], ".,")); notSurname[w] || notName[w] {
			return end
		}
		end, i = j, j
	}
	return end
}

// knownNames finds a common first name followed by a surname.
func knownNames(s string, add func(Kind, int, int)) {
	for i := 0; i < len(s); {
		if c := s[i]; c < 'A' || c > 'Z' || i > 0 && (isWord(s[i-1]) || strings.IndexByte("-./@#$\\", s[i-1]) >= 0) {
			i++
			continue
		}
		j := i + 1
		for j < len(s) && s[j] >= 'a' && s[j] <= 'z' {
			j++
		}
		if j-i < 2 || j-i > 14 || !givenNames[strings.ToLower(s[i:j])] {
			i = j
			continue
		}
		end := surnames(s, j)
		if end == 0 {
			i = j
			continue
		}
		add(KindName, i, end)
		i = end
	}
}

func nameLinkWord(w string) bool {
	switch w {
	case "de", "del", "der", "den", "di", "da", "van", "von", "bin", "ibn", "dos", "du":
		return true
	}
	return false
}

// surnames reads up to three family-name words after a first name that ends
// at i and returns where they end (0 when there is none).
func surnames(s string, i int) int {
	end, found := 0, 0
	for n := 0; n < 6 && found < 3; n++ {
		if i >= len(s) || s[i] != ' ' && s[i] != '\t' {
			return end
		}
		i++
		j := i
		for j < len(s) {
			r, w := utf8.DecodeRuneInString(s[j:])
			if !unicode.IsLetter(r) && !(j > i && (r == '\'' || r == '’' || r == '-')) {
				break
			}
			j += w
		}
		if j == i {
			return end
		}
		word := s[i:j]
		low := strings.ToLower(word)
		first, _ := utf8.DecodeRuneInString(word)
		switch {
		case nameLinkWord(low):
			i = j
			continue
		case !unicode.IsUpper(first) || notSurname[low]:
			return end
		case utf8.RuneCountInString(word) == 1: // an initial
			if j < len(s) && s[j] == '.' {
				j++
			}
			i = j
			continue
		case word == strings.ToUpper(word): // SQL, API, AWS
			return end
		case j < len(s) && (s[j] == '(' || s[j] == '_' || isDigit(s[j])):
			return end
		}
		end, i = j, j
		found++
	}
	return end
}

var (
	personColumn = regexp.MustCompile(`(?i)^(?:(?:full|first|last|given|family|middle|maiden|customer|client|patient|employee|contact|holder|card[ _\-]?holder|account[ _\-]?holder|recipient|passenger|guest|student)[ _\-]?name|surname|forename|card[ _\-]?holder)$`)
	phoneColumn  = regexp.MustCompile(`(?i)^(?:(?:home|work|mobile|contact|customer|cell)[ _\-]?)?(?:phone|mobile|telephone|tel|cell|fax|msisdn|whatsapp)(?:[ _\-]?(?:number|num|no))?$`)
	otherColumn  = regexp.MustCompile(`(?i)^(?:(?:street|home|billing|shipping|postal|mailing)[ _\-]?address(?:[ _\-]?line)?(?:[ _\-]?\d)?|address[ _\-]?(?:line)?[ _\-]?\d|street|date[ _\-]?of[ _\-]?birth|dob|birth[ _\-]?date|birthday|ssn|social[ _\-]?security(?:[ _\-]?number)?|national[ _\-]?id|passport(?:[ _\-]?(?:number|no))?|tax[ _\-]?id|aadhaar|pan[ _\-]?number|driver'?s?[ _\-]?licen[cs]e)$`)
	insertRe     = regexp.MustCompile(`(?i)\binsert\s+into\s+[^\s(]+\s*\(([^()]*)\)\s*values\s*`)
)

func columnKind(h string) Kind {
	h = strings.Trim(strings.TrimSpace(h), "\"'`[]")
	switch {
	case personColumn.MatchString(h):
		return KindName
	case phoneColumn.MatchString(h):
		return KindPhone
	case otherColumn.MatchString(h):
		return KindPersonal
	}
	return ""
}

// tables hides whole columns of personal data in comma, tab, semicolon and
// pipe separated tables and in SQL inserts, where nothing next to a value
// says what it is.
func tables(s string, add func(Kind, int, int)) {
	if !tableWords(s) {
		return
	}
	pos := 0
	for pos < len(s) {
		end := lineEnd(s, pos)
		sep, kinds := tableHeader(s[pos:end])
		next := end + 1
		for kinds != nil && next < len(s) {
			e := lineEnd(s, next)
			row := strings.TrimRight(s[next:e], "\r")
			cells := splitCells(row, sep)
			if strings.TrimSpace(row) == "" || len(cells) != len(kinds) {
				break
			}
			for i, c := range cells {
				a, b := trimCell(row, c[0], c[1])
				if kinds[i] != "" && strings.Trim(row[a:b], "-: ") != "" { // not a markdown rule line
					add(kinds[i], next+a, next+b)
				}
			}
			next = e + 1
		}
		pos = next
	}
	for _, l := range insertRe.FindAllStringSubmatchIndex(s, -1) {
		cols := strings.Split(s[l[2]:l[3]], ",")
		kinds := make([]Kind, len(cols))
		found := false
		for i, c := range cols {
			kinds[i] = columnKind(c)
			found = found || kinds[i] != ""
		}
		if found {
			insertRows(s, l[1], kinds, add)
		}
	}
}

// tableWords is a quick check that a table worth reading may be present.
func tableWords(s string) bool {
	for _, w := range []string{"name", "NAME", "Name", "hone", "HONE", "obile", "ddress", "irth", "dob", "DOB", "ssn", "SSN", "assport", "ardholder"} {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

func lineEnd(s string, pos int) int {
	if i := strings.IndexByte(s[pos:], '\n'); i >= 0 {
		return pos + i
	}
	return len(s)
}

// tableHeader reads a header line and says which columns hold personal data.
func tableHeader(line string) (byte, []Kind) {
	line = strings.TrimRight(line, "\r")
	if len(line) > 2000 || !tableWords(line) || strings.ContainsAny(line, "(){}=<>") {
		return 0, nil
	}
	for _, sep := range []byte{',', '\t', ';', '|'} {
		if strings.IndexByte(line, sep) < 0 {
			continue
		}
		cells := splitCells(line, sep)
		kinds := make([]Kind, len(cells))
		found := false
		for i, c := range cells {
			h := strings.Trim(strings.TrimSpace(line[c[0]:c[1]]), "\"'")
			if len(h) > 40 || strings.Count(h, " ") > 3 {
				return 0, nil
			}
			kinds[i] = columnKind(h)
			found = found || kinds[i] != ""
		}
		if found && len(cells) > 1 {
			return sep, kinds
		}
	}
	return 0, nil
}

// splitCells returns the ranges of the cells of a row, minding quotes.
func splitCells(row string, sep byte) [][2]int {
	var out [][2]int
	start, quoted := 0, false
	for i := 0; i < len(row); i++ {
		switch {
		case row[i] == '"':
			quoted = !quoted
		case row[i] == sep && !quoted:
			out = append(out, [2]int{start, i})
			start = i + 1
		}
	}
	return append(out, [2]int{start, len(row)})
}

func trimCell(row string, a, b int) (int, int) {
	for a < b && strings.IndexByte(" \t\"'", row[a]) >= 0 {
		a++
	}
	for b > a && strings.IndexByte(" \t\"'", row[b-1]) >= 0 {
		b--
	}
	return a, b
}

// insertRows walks the value lists of one SQL insert that start at i.
func insertRows(s string, i int, kinds []Kind, add func(Kind, int, int)) {
	space := func(also string) {
		for i < len(s) && strings.IndexByte(" \t\r\n"+also, s[i]) >= 0 {
			i++
		}
	}
	for {
		space(",")
		if i >= len(s) || s[i] != '(' {
			return
		}
		i++
		for col := 0; ; col++ {
			space("")
			if i < len(s) && s[i] == '\'' {
				a := i + 1
				for i = a; i < len(s) && (s[i] != '\'' || i+1 < len(s) && s[i+1] == '\''); i++ {
					if s[i] == '\'' {
						i++
					}
				}
				if col < len(kinds) && kinds[col] != "" && i > a {
					add(kinds[col], a, min(i, len(s)))
				}
				i++
			}
			for i < len(s) && s[i] != ',' && s[i] != ')' {
				i++
			}
			if i >= len(s) {
				return
			}
			i++
			if s[i-1] == ')' {
				break
			}
		}
	}
}
