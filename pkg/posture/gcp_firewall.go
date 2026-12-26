// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// maxFirewallAsks is for how many servers Google is asked which firewall
// policies apply to them.
const maxFirewallAsks = 300

// What a firewall rule does with the connections it is about.
const (
	fwAllow = "allow"
	fwDeny  = "deny"
	fwNext  = "goto_next" // the next group of rules decides
)

// gcpRule is a firewall rule as far as it is about everyone on the internet.
type gcpRule struct {
	on    string // the resource that stands for the rule
	name  string
	prio  int
	act   string
	ports []Port
}

// gcpCard is a network card with an address on the internet.
type gcpCard struct {
	server       int // index in the resources
	net, name    string
	inside       net.IP
	tags         []string
	account      string
	hasV4, hasV6 bool
}

// gcpPorts reads protocols with their ports, for every source.
func gcpPorts(list []jv, proto string, sources []string) []Port {
	var out []Port
	for _, l := range list {
		p := strings.ToLower(l.s(proto))
		switch p {
		case "6":
			p = "tcp"
		case "17":
			p = "udp"
		case "", "icmp", "1", "58":
			continue
		}
		for _, src := range sources {
			ports := l.strs("ports")
			if len(ports) == 0 {
				out = append(out, Port{From: 0, To: 65535, Proto: p, Source: src})
			}
			for _, r := range ports {
				out = append(out, portRange(r, p, src))
			}
		}
	}
	return out
}

func everySource(ranges []string) []string {
	var out []string
	for _, a := range ranges {
		if everyone(a) {
			out = append(out, a)
		}
	}
	return out
}

func gcpPriority(f jv) int {
	if f.s("priority") != "" {
		return f.n("priority")
	}
	return 1000 // what Google uses when nobody chose one
}

// gcpClassic turns the firewall rules of a network into the ones for a card.
func gcpClassic(project string, list []jv, k gcpCard) []gcpRule {
	var out []gcpRule
	for _, f := range list {
		if f.b("disabled") || last(f.s("network")) != k.net || !gcpTargets(f.strs("targetTags"), k.tags) || !gcpTargets(f.strs("targetServiceAccounts"), []string{k.account}) {
			continue
		}
		src := everySource(f.strs("sourceRanges"))
		r := gcpRule{on: "gcp://" + project + "/firewall/" + f.s("name"), name: f.s("name"), prio: gcpPriority(f), act: fwAllow, ports: gcpPorts(f.list("allowed"), "IPProtocol", src)}
		if d := gcpPorts(f.list("denied"), "IPProtocol", src); len(d) > 0 {
			r.act, r.ports = fwDeny, d
		}
		if len(r.ports) > 0 {
			out = append(out, r)
		}
	}
	return out
}

// gcpPolicy turns the rules of a firewall policy into the ones for a card.
// Google returns only rules that are meant for the server.
func gcpPolicy(project, region string, p jv, k gcpCard) []gcpRule {
	var out []gcpRule
	for _, f := range p.list("rules") {
		if f.b("disabled") || f.s("direction") == "EGRESS" || f.s("targetType") == "INTERNAL_MANAGED_LB" {
			continue
		}
		m := f.at("match")
		inside := false
		for _, key := range []string{"srcNetworkType", "srcNetworkContext"} {
			switch m.s(key) {
			case "INTRA_VPC", "NON_INTERNET", "VPC_NETWORKS":
				inside = true
			}
		}
		if inside {
			continue
		}
		src := everySource(m.strs("srcIpRanges"))
		if len(m.strs("srcIpRanges"))+len(m.strs("srcAddressGroups"))+len(m.strs("srcFqdns"))+len(m.strs("srcRegionCodes"))+len(m.strs("srcThreatIntelligences"))+len(m.strs("srcNetworks"))+len(m.list("srcSecureTags")) == 0 {
			src = []string{"0.0.0.0/0", "::/0"} // no source at all means every source
		}
		if to := m.strs("destIpRanges"); len(to) > 0 && !slices.ContainsFunc(to, func(c string) bool {
			_, n, err := net.ParseCIDR(c)
			return err == nil && k.inside != nil && n.Contains(k.inside)
		}) {
			continue
		}
		r := gcpRule{prio: f.n("priority"), ports: gcpPorts(m.list("layer4Configs"), "ipProtocol", src)}
		switch f.s("action") {
		case fwAllow, "apply_security_profile_group": // the second looks into the traffic, but lets it in
			r.act = fwAllow
		case fwDeny:
			r.act = fwDeny
		case fwNext:
			r.act = fwNext
		default:
			continue
		}
		if len(r.ports) == 0 {
			continue
		}
		in := p.s("name")
		if p.s("type") == "NETWORK_REGIONAL" || p.s("type") == "SYSTEM_REGIONAL" {
			in = region + "/" + in
		}
		r.on = "gcp://" + project + "/policy/" + in + "/" + strconv.Itoa(r.prio)
		r.name = orElse(p.s("shortName"), orElse(p.s("displayName"), p.s("name"))) + ", rule " + strconv.Itoa(r.prio)
		out = append(out, r)
	}
	return out
}

// gcpDecide goes through groups of rules in the order in which Google does,
// and returns what each rule opens to the internet. In a group the rule with
// the lowest number wins, and at the same number the one that denies.
func gcpDecide(groups [][]gcpRule) map[string][]Port {
	open := map[string][]Port{}
	var closed []Port
	for _, g := range groups {
		slices.SortStableFunc(g, func(a, b gcpRule) int {
			if a.prio != b.prio {
				return a.prio - b.prio
			}
			return strings.Compare(b.act, a.act) // deny before allow
		})
		var skipped []Port
		for _, r := range g {
			switch r.act {
			case fwDeny:
				closed = append(closed, r.ports...)
			case fwNext:
				skipped = append(skipped, r.ports...)
			default:
				left := r.ports
				for _, d := range slices.Concat(closed, skipped) {
					left = without(left, d)
				}
				if len(left) > 0 {
					open[r.on] = append(open[r.on], left...)
				}
			}
		}
	}
	return open
}

// without takes the ports of d away from the list.
func without(l []Port, d Port) []Port {
	var out []Port
	for _, p := range l {
		if p.Source != d.Source || d.Proto != "all" && p.Proto != "all" && d.Proto != p.Proto {
			out = append(out, p)
			continue
		}
		if p.Proto == "all" && d.Proto != "all" {
			// Of all protocols, one is closed: the two with ports stay apart.
			for _, proto := range []string{"tcp", "udp"} {
				one := p
				one.Proto = proto
				if proto == d.Proto {
					out = append(out, without([]Port{one}, d)...)
				} else {
					out = append(out, one)
				}
			}
			continue
		}
		if d.To < p.From || d.From > p.To {
			out = append(out, p)
			continue
		}
		if d.From > p.From {
			low := p
			low.To = d.From - 1
			out = append(out, low)
		}
		if d.To < p.To {
			high := p
			high.From = d.To + 1
			out = append(out, high)
		}
	}
	return out
}

// exposure finds out which ports of the servers the internet reaches. Besides
// the firewall rules of the network, policies of the organization, its folders
// and the network decide, so Google is asked which of them apply to a server.
func (c *gcpCollector) exposure(ctx context.Context, root string, list []jv, cards []gcpCard) {
	s := c.s
	if len(cards) == 0 {
		return
	}
	first := map[string]bool{} // networks whose policies come before their rules
	err := c.list(ctx, c.api("compute", root+"/global/networks"), func(v jv) {
		for _, n := range v.list("items") {
			first[n.s("name")] = n.s("networkFirewallPolicyEnforcementOrder") == "BEFORE_CLASSIC_FIREWALL"
		}
	})
	s.done("network", "The order of firewall rules and policies", err)
	rules := map[string][]Port{}   // what each firewall rule opens on any server
	opens := map[string][]string{} // and on which servers
	for i, k := range cards {
		var org, own, regional [][]gcpRule
		r := &s.Resources[k.server]
		zone, name := r.Region, r.Name
		region := zone
		if j := strings.LastIndex(zone, "-"); j > 0 {
			region = zone[:j]
		}
		kinds := map[string]jv{}
		switch {
		case ctx.Err() != nil:
			return
		case i >= maxFirewallAsks:
			s.done("network", "Firewall policies", fmt.Errorf("the ones for the first %d of %d servers were read", maxFirewallAsks, len(cards)))
		default:
			v, err := c.Get(ctx, c.api("compute", root+"/zones/"+url.PathEscape(zone)+"/instances/"+url.PathEscape(name)+"/getEffectiveFirewalls?networkInterface="+url.QueryEscape(k.name)))
			if !s.done("network", "Firewall policies", err) {
				break // the rules of the network still count
			}
			for _, p := range v.list("firewallPolicys") {
				l := gcpPolicy(c.p, region, p, k)
				for _, x := range l {
					kinds[x.on] = p
				}
				switch p.s("type") {
				case "NETWORK", "SYSTEM_GLOBAL":
					own = append(own, l)
				case "NETWORK_REGIONAL", "SYSTEM_REGIONAL":
					regional = append(regional, l)
				default:
					org = append(org, l)
				}
			}
		}
		classic := gcpClassic(c.p, list, k)
		groups := slices.Clone(org)
		if first[k.net] {
			groups = append(slices.Concat(groups, own, regional), classic)
		} else {
			groups = slices.Concat(append(groups, classic), own, regional)
		}
		open := gcpDecide(groups)
		for _, x := range classic {
			if _, seen := rules[x.on]; !seen && x.act == fwAllow {
				rules[x.on] = []Port{}
			}
		}
		for _, on := range sortedNames(open) {
			var l []Port
			for _, p := range open[on] {
				if v6 := strings.Contains(p.Source, ":"); v6 && k.hasV6 || !v6 && k.hasV4 {
					l = addPort(l, p)
				}
			}
			for _, p := range l {
				s.Resources[k.server].Ports = addPort(s.Resources[k.server].Ports, p)
			}
			if len(l) > 0 {
				opens[on] = append(opens[on], name)
			}
			p, policy := kinds[on]
			if !policy {
				for _, x := range l {
					rules[on] = addPort(rules[on], x)
				}
				continue
			}
			if len(l) == 0 {
				continue
			}
			f := s.resource(on)
			if f == nil {
				prio := last(on)
				n := Resource{ID: on, Kind: ResFirewall, Name: orElse(p.s("shortName"), orElse(p.s("displayName"), p.s("name"))) + ", rule " + prio}
				n.attr("policy", p.s("name"))
				n.attr("policy_type", p.s("type"))
				n.attr("policy_short", orElse(p.s("shortName"), p.s("displayName")))
				n.attr("rule", prio)
				if strings.HasSuffix(p.s("type"), "_REGIONAL") {
					n.Region = region
				}
				s.Resources = append(s.Resources, n)
				f = &s.Resources[len(s.Resources)-1]
			}
			for _, x := range l {
				f.Ports = addPort(f.Ports, x)
			}
		}
	}
	// A rule that is used shows what it really opens. One that no server uses
	// keeps what it would open.
	for on, l := range rules {
		if f := s.resource(on); f != nil {
			f.Ports = l
		}
	}
	for on, l := range opens {
		if f := s.resource(on); f != nil {
			f.attr("opens_on", strings.Join(uniqSorted(l), ","))
		}
	}
}

func addPort(l []Port, p Port) []Port {
	if slices.Contains(l, p) {
		return l
	}
	return append(l, p)
}
