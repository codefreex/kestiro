// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package assets

import (
	"net"
	"net/netip"
	"strings"
)

// AddrClass groups IP addresses by how the scope check treats them.
type AddrClass string

const (
	ClassPublic      AddrClass = "public"
	ClassMetadata    AddrClass = "metadata"    // cloud instance metadata: never
	ClassUnspecified AddrClass = "unspecified" // 0.0.0.0, :: : never
	ClassReserved    AddrClass = "reserved"    // multicast, broadcast, documentation, 240/4: never
	ClassLoopback    AddrClass = "loopback"    // local lab only
	ClassPrivate     AddrClass = "private"     // local lab only
	ClassLinkLocal   AddrClass = "link_local"  // local lab only
)

// LabOnly reports whether the class is reachable only from a local lab.
func (c AddrClass) LabOnly() bool {
	return c == ClassLoopback || c == ClassPrivate || c == ClassLinkLocal
}

// Never reports whether the class is refused even for a local lab.
func (c AddrClass) Never() bool {
	return c == ClassMetadata || c == ClassUnspecified || c == ClassReserved
}

// Label is a customer-facing description.
func (c AddrClass) Label() string {
	switch c {
	case ClassMetadata:
		return "a cloud metadata address"
	case ClassUnspecified:
		return "an unspecified address"
	case ClassReserved:
		return "a reserved or broadcast address"
	case ClassLoopback:
		return "a loopback address (this machine)"
	case ClassPrivate:
		return "a private network address"
	case ClassLinkLocal:
		return "a link-local address"
	}
	return "a public address"
}

// metadataAddrs are cloud instance metadata and credential endpoints.
var metadataAddrs = mustAddrs(
	"169.254.169.254", // AWS, Azure, GCP, Oracle, DigitalOcean, OpenStack
	"169.254.169.253", // AWS VPC DNS (Route 53 resolver)
	"169.254.169.123", // AWS time sync
	"169.254.170.2",   // AWS ECS task credentials
	"169.254.170.23",  // AWS EKS pod identity
	"100.100.100.200", // Alibaba Cloud
	"192.0.0.192",     // Oracle Cloud (classic)
	"fd00:ec2::254",   // AWS IPv6 metadata
	"fd00:ec2::23",    // AWS EKS pod identity (IPv6)
	"fd20:ce::254",    // GCP IPv6 metadata
)

// metadataHosts are host names that point at metadata services.
var metadataHosts = map[string]bool{
	"metadata.google.internal":     true,
	"metadata.goog":                true,
	"metadata":                     true,
	"instance-data":                true,
	"instance-data.ec2.internal":   true,
	"metadata.azure.com":           true,
	"metadata.platformequinix.com": true,
	"metadata.packet.net":          true,
}

// IsMetadataHost reports whether a host name is a known metadata endpoint.
func IsMetadataHost(h string) bool {
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	return metadataHosts[h]
}

var (
	privatePrefixes = mustPrefixes(
		"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"100.64.0.0/10", // carrier-grade NAT, used by cloud VPCs and Tailscale
		"fc00::/7",      // unique local
		"198.18.0.0/15", // benchmarking, often internal
	)
	reservedPrefixes = mustPrefixes(
		"0.0.0.0/8", "192.0.0.0/24", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
		"240.0.0.0/4", "255.255.255.255/32", "224.0.0.0/4",
		"ff00::/8", "2001:db8::/32", "100::/64", "3fff::/20",
	)
	nat64Prefixes = mustPrefixes("64:ff9b::/96", "64:ff9b:1::/48")
	sixToFour     = netip.MustParsePrefix("2002::/16")
	teredo        = netip.MustParsePrefix("2001::/32")
)

// ClassifyIP sorts an address. IPv4-mapped, NAT64, 6to4 and Teredo forms
// are unwrapped first so ::ffff:169.254.169.254 is still metadata.
func ClassifyIP(ip net.IP) AddrClass {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return ClassReserved
	}
	return classifyAddr(a.Unmap())
}

func classifyAddr(a netip.Addr) AddrClass {
	if a.Is6() {
		if v4, ok := embeddedV4(a); ok {
			if c := classifyAddr(v4); c != ClassPublic {
				return c
			}
		}
	}
	if metadataAddrs[a] {
		return ClassMetadata
	}
	switch {
	case a.IsUnspecified():
		return ClassUnspecified
	case a.IsLoopback():
		return ClassLoopback
	case a.IsLinkLocalUnicast():
		return ClassLinkLocal
	case a.IsMulticast(), a.IsInterfaceLocalMulticast(), a.IsLinkLocalMulticast():
		return ClassReserved
	}
	for _, p := range reservedPrefixes {
		if p.Contains(a) {
			if p.Bits() == 8 && a.Is4() && a.As4()[0] == 0 {
				return ClassUnspecified
			}
			return ClassReserved
		}
	}
	for _, p := range privatePrefixes {
		if p.Contains(a) {
			return ClassPrivate
		}
	}
	return ClassPublic
}

// embeddedV4 extracts an IPv4 address carried inside an IPv6 one.
func embeddedV4(a netip.Addr) (netip.Addr, bool) {
	b := a.As16()
	for _, p := range nat64Prefixes {
		if p.Contains(a) {
			return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
		}
	}
	if sixToFour.Contains(a) {
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	}
	if teredo.Contains(a) {
		// Teredo client address is the last 32 bits, inverted.
		return netip.AddrFrom4([4]byte{^b[12], ^b[13], ^b[14], ^b[15]}), true
	}
	// IPv4-compatible (deprecated) ::a.b.c.d
	zero := true
	for _, x := range b[:12] {
		if x != 0 {
			zero = false
			break
		}
	}
	if zero && (b[12]|b[13]) != 0 {
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	}
	return netip.Addr{}, false
}

func mustAddrs(ss ...string) map[netip.Addr]bool {
	m := make(map[netip.Addr]bool, len(ss))
	for _, s := range ss {
		m[netip.MustParseAddr(s)] = true
	}
	return m
}

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}
