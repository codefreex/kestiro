// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package redact

import (
	"strings"
	"testing"
)

// TestREQ_ENT009_PersonalData seeds names, phone numbers, IPv6 addresses and
// account numbers in the shapes they have in code, logs and data files.
func TestREQ_ENT009_PersonalData(t *testing.T) {
	cases := []struct {
		kind   Kind
		in     string
		hidden []string
	}{
		{KindPhone, "call +44 20 7946 0958 now", []string{"7946 0958"}},
		{KindPhone, "call +1 (415) 555-2671", []string{"555-2671"}},
		{KindPhone, "tel:+14155552671", []string{"4155552671"}},
		{KindPhone, "ring (415) 555-2671 or 415.555.2672", []string{"555-2671", "555.2672"}},
		{KindPhone, `{"mobile": "9876543210"}`, []string{"9876543210"}},
		{KindPhone, "phone_number=020 7946 0958", []string{"7946 0958"}},
		{KindPhone, "Büro: 030 1234 5678", []string{"1234 5678"}},
		{KindName, "ticket from Priya Raghunathan about billing", []string{"Priya", "Raghunathan"}},
		{KindName, "Maria del Carmen Gutiérrez signed", []string{"Maria", "Gutiérrez"}},
		{KindName, "John Q. Public", []string{"John", "Public"}},
		{KindName, `"firstName": "Zorah", "last_name": "Quillfeather"`, []string{"Zorah", "Quillfeather"}},
		{KindName, "customer_name: Zorah Quillfeather\nplan: pro", []string{"Zorah", "Quillfeather"}},
		{KindName, "Patient: Zorah Quillfeather (ward 4)", []string{"Zorah", "Quillfeather"}},
		{KindName, "Dear Zorah Quillfeather,", []string{"Zorah", "Quillfeather"}},
		{KindName, "Dr. Quillfeather said so", []string{"Quillfeather"}},
		{KindName, "full_name = '李小龙'", []string{"李小龙"}},
		{KindName, "id,first_name,last_name,plan\n1,Zorah,Quillfeather,pro\n2,Odalric,Penhaligon,free\n", []string{"Zorah", "Quillfeather", "Odalric", "Penhaligon"}},
		{KindName, "| id | Full name | plan |\n|---|---|---|\n| 1 | Zorah Quillfeather | pro |\n", []string{"Zorah", "Quillfeather"}},
		{KindName, "INSERT INTO customers (id, first_name, last_name, dob) VALUES (1, 'Zorah', 'O''Quill', '1990-02-03'), (2,'Odalric','Pen','1991-04-05');", []string{"Zorah", "O''Quill", "1990-02-03", "Odalric", "1991-04-05"}},
		{KindPhone, "name;phone\nx;5550001111\n", []string{"5550001111"}},
		{KindNationalID, "SSN on file 219-09-9999.", []string{"219-09-9999"}},
		{KindBank, "pay to GB82 WEST 1234 5698 7654 32 today", []string{"1234 5698", "7654 32"}},
		{KindBank, "iban=DE89370400440532013000", []string{"DE89370400440532013000"}},
		{KindIPv4, "from 2001:db8:85a3::8a2e:370:7334 port 22", []string{"8a2e", "7334"}},
		{KindIPv4, "listen [fd12:3456:789a:1::1]:443", []string{"789a"}},
		{KindIPv4, "fe80::1ff:fe23:4567:890a", []string{"4567"}},
	}
	for _, c := range cases {
		ms := Find(c.in, Options{IncludeIPs: true, Personal: true})
		found := false
		for _, m := range ms {
			found = found || m.Kind == c.kind
		}
		if !found {
			t.Errorf("%q: no %s found, only %v", c.in, c.kind, ms)
		}
		s := NewSession(Options{IncludeIPs: true, Personal: true})
		out := s.Redact(c.in)
		for _, h := range c.hidden {
			if strings.Contains(out, h) {
				t.Errorf("%q left in %q", h, out)
			}
			if c.kind != KindIPv4 && strings.Contains(String(c.in), h) {
				t.Errorf("%q left in the log line %q", h, String(c.in))
			}
		}
		if got := s.Restore(out); got != c.in {
			t.Errorf("restore = %q, want %q", got, c.in)
		}
	}
}

// TestREQ_ENT009_CodeIsNotPersonalData keeps ordinary code, versions, dates
// and product names readable.
func TestREQ_ENT009_CodeIsNotPersonalData(t *testing.T) {
	for _, in := range []string{
		"x := a+12345678",
		"2026-12-24T10:00:00+05:30",
		"version 1.415.555.2671-rc1",
		"id 415-555-2671-aa91",
		"uuid 123e4567-e89b-12d3-a456-426614174000",
		"@@ -120,45 +130,4500 @@ func main() {",
		"sum = 0123456789",
		"std::vector<int> a; dead::beef(); a::b",
		"at 12:30:45 the MAC aa:bb:cc:dd:ee:ff",
		"listen on ::1 and [::]:80",
		"firstName: String(required), last_name = Column(Text)",
		"first_name: string\nlast_name: string",
		`placeholder="First name"`,
		"const firstName = form.firstName",
		"Dear Customer Support Team,",
		"Charles River, Victoria Falls and St. James Park",
		"Victoria Station", "Ross Island", "Kim API", "Lambda Function", "Token Expired", "Access Denied",
		"name,version,license\nleft-pad,1.3.0,MIT\n",
		"SELECT first_name, last_name FROM users",
		"def f(first_name, last_name):\n    return first_name, last_name\n",
		"port 8080-8090, range 100-200-3000",
		"phone: string", "tel = None",
		"0xdeadbeef 0b1010 1e+12345678",
	} {
		for _, m := range Find(in, Options{IncludeIPs: true, Personal: true}) {
			t.Errorf("%q: %s %q", in, m.Kind, in[m.Start:m.End])
		}
	}
}

// TestOverlappingValuesAreHiddenWhole: a value that starts inside another
// one must not leave its tail behind.
func TestOverlappingValuesAreHiddenWhole(t *testing.T) {
	in := `password = "x1@corp.example.org,ghp_` + strings.Repeat("a1B2", 9) + `"`
	if out := String(in); strings.Contains(out, "a1B2") {
		t.Fatalf("tail left: %s", out)
	}
}

func TestREQ_INT004_KeyWithoutItsEnd(t *testing.T) {
	body := strings.Repeat("MIIEpAIBAAKCAQEA7b"+"x9Kq2Lm+/", 2)
	for _, text := range []string{
		"-----BEGIN RSA PRIVATE KEY-----\n" + body + "\n" + body, "key = \"-----BEGIN PRIVATE KEY-----\\n" + body + "\\n\" +\n  \"" + body,
	} {
		if out := String(text); strings.Contains(out, "MIIE") {
			t.Errorf("left in the text: %q", out)
		}
	}
}
