// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/dome"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
)

// RecordKind is the kind of the signed record of a check: what the vendor
// itself said about who may use what.
const RecordKind = "account-check"

func init() { dome.ProofKinds[RecordKind] = true }

// MarkName is the name of the tag or label that proves who owns a cloud
// account. Only an administrator of the account can set it.
const MarkName = "kestiro-verify"

// ---------------------------------------------------------------------------
// Ownership of cloud accounts

func (o Options) awsWhoAmI(ctx context.Context, a Account, secret string) (string, error) {
	x, err := newAWS(a, secret, o)
	if err != nil {
		return "", err
	}
	return x.whoami(ctx)
}

type cloudMark struct {
	id    string
	marks map[string]string
}

func (o Options) gcpProject(ctx context.Context, a Account, secret string) (cloudMark, error) {
	c, base, err := o.gcpClient(a, secret)
	if err != nil {
		return cloudMark{}, err
	}
	v, err := c.Get(ctx, orElse(base, "https://cloudresourcemanager.googleapis.com")+"/v1/projects/"+url.PathEscape(a.Ref))
	return cloudMark{v.s("projectId"), v.strMap("labels")}, err
}

func (o Options) azureSubscription(ctx context.Context, a Account, secret string) (cloudMark, error) {
	c, base, err := o.microsoftClient(a, secret, "https://management.azure.com", azureAllow)
	if err != nil {
		return cloudMark{}, err
	}
	v, err := c.Get(ctx, orElse(base, "https://management.azure.com")+"/subscriptions/"+url.PathEscape(a.Ref)+"?api-version=2022-12-01")
	return cloudMark{strings.ToLower(v.s("subscriptionId")), v.strMap("tags")}, err
}

// roleMarks reads the tags of every role, page by page, until want is found.
func (x *awsClient) roleMarks(ctx context.Context, want string) (bool, error) {
	kv := []string{"Filter.member.1", "Role", "MaxItems", "1000"}
	for i := 0; i < maxPages; i++ {
		n, err := x.query(ctx, "iam", x.home, iamV, "GetAccountAuthorizationDetails", kv...)
		if err != nil {
			return false, err
		}
		r := n.at("GetAccountAuthorizationDetailsResult")
		if r == nil {
			return false, nil
		}
		for _, role := range r.all("RoleDetailList/member") {
			if strings.EqualFold(xmlTags(role.all("Tags/member"), "Key", "Value")[MarkName], want) {
				return true, nil
			}
		}
		if !r.b("IsTruncated") || r.s("Marker") == "" {
			return false, nil
		}
		kv = []string{"Filter.member.1", "Role", "MaxItems", "1000", "Marker", r.s("Marker")}
	}
	return false, nil
}

// Owns reads the account now and reports whether it carries the token.
func (o Options) Owns(ctx context.Context, a Account, secret, token string) error {
	if yes, local := a.replaced(); yes && !local {
		return fmt.Errorf("this account is read from another address than the one of %s, so its answers do not prove who owns it", a.Provider.Label())
	}
	missing := func(what string) error {
		return fmt.Errorf("Kestiro can read the account, but %s. Only an administrator of the account can set it, which is why it proves that the account is yours", what)
	}
	switch a.Provider {
	case AWS:
		x, err := newAWS(a, secret, o)
		if err != nil {
			return err
		}
		id, err := x.whoami(ctx)
		if err != nil {
			return err
		}
		if id != a.Ref {
			return fmt.Errorf("the sign-in belongs to AWS account %s, not %s", id, a.Ref)
		}
		ok, err := x.roleMarks(ctx, token)
		if err != nil {
			return err
		}
		if !ok {
			return missing("no role in it has the tag " + MarkName + " with the value " + token)
		}
		return nil
	case GCP:
		m, err := o.gcpProject(ctx, a, secret)
		if err != nil {
			return err
		}
		if !strings.EqualFold(m.id, a.Ref) {
			return fmt.Errorf("the sign-in belongs to project %s, not %s", m.id, a.Ref)
		}
		if !strings.EqualFold(m.marks[MarkName], token) {
			return missing("the project has no label " + MarkName + " with the value " + token)
		}
		return nil
	case Azure:
		m, err := o.azureSubscription(ctx, a, secret)
		if err != nil {
			return err
		}
		if !strings.EqualFold(m.id, a.Ref) {
			return fmt.Errorf("the sign-in belongs to subscription %s, not %s", m.id, a.Ref)
		}
		if !strings.EqualFold(m.marks[MarkName], token) {
			return missing("the subscription has no tag " + MarkName + " with the value " + token)
		}
		return nil
	}
	return fmt.Errorf("%s accounts cannot be proven this way", a.Provider.Label())
}

// replaced reports whether an account is read from an address that
// somebody typed in place of the vendor's, and whether that is a test server on
// this computer. Such a server can claim any account and any address, so what
// it says never counts for anything outside this computer.
func (a Account) replaced() (yes, local bool) {
	if a.Config.BaseURL == "" || a.Provider == Database {
		return false, false
	}
	u, err := url.Parse(a.Config.BaseURL)
	return true, err == nil && onThisComputer(u.Hostname())
}

func onThisComputer(host string) bool {
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}

// CloudProof proves ownership of cloud accounts, and of servers and load
// balancers inside them, through the connected read-only access.
type CloudProof struct {
	Store   *Store
	Options Options
	// Verified lists the registered cloud accounts whose proof is valid.
	Verified func(ctx context.Context) ([]assets.Asset, error)
}

// Target is how a cloud account is written in the asset list.
func (a Account) Target() string {
	switch a.Provider {
	case AWS:
		return "aws:" + a.Ref
	case GCP:
		return "gcp:" + a.Ref
	case Azure:
		return "azure:" + a.Ref
	}
	return ""
}

func (c *CloudProof) account(ctx context.Context, value string) (Account, error) {
	accs, err := c.Store.Accounts(ctx)
	if err != nil {
		return Account{}, err
	}
	for _, a := range accs {
		if t := a.Target(); t != "" && strings.EqualFold(t, value) {
			return a, nil
		}
	}
	p, ref, _ := strings.Cut(value, ":")
	return Account{}, fmt.Errorf("the account is not connected yet; connect it with read-only access first: kestiro accounts connect %s --account %s", p, ref)
}

func (c *CloudProof) secret(ctx context.Context, a Account) (string, error) {
	if c.Options.Secret == nil {
		return "", nil
	}
	return c.Options.Secret(ctx, a.SecretName())
}

// Verify implements assets.Verifier.
func (c *CloudProof) Verify(ctx context.Context, as assets.Asset) (assets.ProofMethod, error) {
	a, err := c.account(ctx, as.Value)
	if err != nil {
		return assets.ProofNone, err
	}
	s, err := c.secret(ctx, a)
	if err != nil {
		return assets.ProofNone, err
	}
	if err := c.Options.Owns(ctx, a, s, as.Token); err != nil {
		return assets.ProofNone, errors.New(plainError(err))
	}
	return assets.ProofCloudRole, nil
}

// VerifyHost implements assets.HostVerifier: a host is yours when every address
// it has belongs to a server or load balancer in cloud accounts that you proved
// to own. The accounts are asked again each time, for the proof as well as for
// the address, so a proof that was removed or an address that was released
// stops counting at once.
func (c *CloudProof) VerifyHost(ctx context.Context, as assets.Asset, ips []net.IP) error {
	var proven []assets.Asset
	if c.Verified != nil {
		var err error
		if proven, err = c.Verified(ctx); err != nil {
			return err
		}
	}
	if len(proven) == 0 {
		return errors.New("no cloud account of yours is proven yet")
	}
	t := Target{Host: as.Host}
	open := map[string]bool{} // addresses that no account vouched for yet
	outside := false
	for _, ip := range ips {
		t.IPs = append(t.IPs, ip.String())
		open[ip.String()] = true
		outside = outside || !ip.IsLoopback()
	}
	if len(open) == 0 {
		return fmt.Errorf("%s has no address", as.Host)
	}
	if n, err := net.DefaultResolver.LookupCNAME(ctx, as.Host); err == nil && net.ParseIP(as.Host) == nil {
		if n = strings.TrimSuffix(n, "."); n != "" && !strings.EqualFold(n, as.Host) {
			t.Node = n // the name of a load balancer behind the own name
		}
	}
	var last error
	for _, p := range proven {
		a, err := c.account(ctx, p.Value)
		if err != nil {
			continue
		}
		if yes, _ := a.replaced(); yes && outside {
			last = fmt.Errorf("%s is read from a test address, so it proves nothing about addresses outside this computer", p.Value)
			continue
		}
		sn, err := c.Store.Snapshot(ctx, a.ID)
		if err != nil {
			return err
		}
		if sn == nil {
			last = fmt.Errorf("%s was not checked yet; run: kestiro accounts check %s", p.Value, a.Ref)
			continue
		}
		asked := false
		for i := range sn.Resources {
			r := &sn.Resources[i]
			alias := t
			alias.Host = t.Node
			if !sameHostAs(r, t) && (t.Node == "" || !sameHostAs(r, alias)) {
				continue
			}
			if !asked {
				if _, err := c.Verify(ctx, p); err != nil {
					last = fmt.Errorf("%s is no longer proven: %w", p.Value, err)
					break
				}
				asked = true
			}
			s, err := c.secret(ctx, a)
			if err != nil {
				return err
			}
			mine, err := c.Options.stillThere(ctx, a, s, r, t)
			if err != nil {
				last = errors.New(plainError(err))
				continue
			}
			for _, ip := range mine {
				delete(open, ip)
			}
			if len(open) == 0 {
				return nil
			}
		}
	}
	if len(open) < len(ips) && len(ips) > 1 {
		return fmt.Errorf("%s also points to %s, which is not in your proven cloud accounts", as.Host, joinAnd(sortedNames(open), 5))
	}
	if last != nil {
		return last
	}
	return fmt.Errorf("%s is not the address of a server or load balancer in your proven cloud accounts", as.Host)
}

// stillThere asks the vendor which of the addresses a server has right now.
func (o Options) stillThere(ctx context.Context, a Account, secret string, r *Resource, t Target) ([]string, error) {
	var mine []string
	has := func(ip string) {
		x := net.ParseIP(strings.TrimSpace(ip))
		for _, w := range t.IPs {
			if y := net.ParseIP(w); x != nil && y != nil && x.Equal(y) {
				mine = append(mine, w)
			}
		}
	}
	answer := func(err error) ([]string, error) {
		if err == nil && len(mine) == 0 {
			err = fmt.Errorf("%s no longer has this address", r.Name)
		}
		return mine, err
	}
	switch a.Provider {
	case AWS:
		x, err := newAWS(a, secret, o)
		if err != nil {
			return nil, err
		}
		if r.Attrs["balancer"] == "yes" {
			version, by, id, list := elbV, "LoadBalancerArns.member.1", r.ID, "LoadBalancers"
			if r.Attrs["classic"] == "yes" {
				version, by, id, list = elb1, "LoadBalancerNames.member.1", r.Name, "LoadBalancerDescriptions"
			}
			n, err := x.query(ctx, "elasticloadbalancing", r.Region, version, "DescribeLoadBalancers", by, id)
			if err != nil {
				return nil, err
			}
			for _, l := range n.all("DescribeLoadBalancersResult/" + list + "/member") {
				// AWS decides what the name of a load balancer points to.
				if h := l.s("DNSName"); h != "" && (strings.EqualFold(h, t.Host) || strings.EqualFold(h, t.Node)) {
					return t.IPs, nil
				}
			}
			return answer(nil)
		}
		if r.Kind != ResServer {
			return answer(nil)
		}
		n, err := x.query(ctx, "ec2", r.Region, ec2V, "DescribeInstances", "InstanceId.1", r.Attrs["instance"])
		if err != nil {
			return nil, err
		}
		for _, i := range n.all("reservationSet/item/instancesSet/item") {
			if i.s("instanceState/name") != "running" {
				continue
			}
			has(i.s("ipAddress"))
			for _, ni := range i.all("networkInterfaceSet/item") {
				for _, p := range ni.all("privateIpAddressesSet/item") {
					if ip := p.s("association/publicIp"); ip != i.s("ipAddress") {
						has(ip)
					}
				}
				for _, p := range ni.all("ipv6AddressesSet/item") {
					has(p.s("ipv6Address"))
				}
			}
		}
		return answer(nil)
	case GCP:
		c, base, err := o.gcpClient(a, secret)
		if err != nil {
			return nil, err
		}
		if r.Kind != ResServer {
			return answer(nil)
		}
		v, err := c.Get(ctx, orElse(base, "https://compute.googleapis.com")+"/compute/v1/projects/"+url.PathEscape(a.Ref)+"/zones/"+url.PathEscape(r.Region)+"/instances/"+url.PathEscape(r.Name))
		if err != nil {
			return nil, err
		}
		for _, ni := range v.list("networkInterfaces") {
			for _, ac := range ni.list("accessConfigs") {
				has(ac.s("natIP"))
			}
			for _, ac := range ni.list("ipv6AccessConfigs") {
				has(ac.s("externalIpv6"))
			}
		}
		return answer(nil)
	case Azure:
		c, base, err := o.microsoftClient(a, secret, "https://management.azure.com", azureAllow)
		if err != nil {
			return nil, err
		}
		return answer(microsoftPages(ctx, c, orElse(base, "https://management.azure.com")+"/subscriptions/"+url.PathEscape(a.Ref)+"/providers/Microsoft.Network/publicIPAddresses?api-version=2024-01-01", "nextLink", func(v jv) {
			has(v.s("properties/ipAddress"))
		}))
	}
	return answer(nil)
}

// stillOurs asks the vendor whether what is behind an address still belongs to
// the account. Addresses and names are given to others once they are free, so
// what the last check saw is not enough to connect to one.
func (o Options) stillOurs(ctx context.Context, a Account, secret string, sn *Snapshot, p Probe) error {
	r := sn.resource(p.To)
	if r == nil {
		return errors.New("it is not in the last check")
	}
	host := p.Address
	if p.Way == "tcp" {
		host, _, _ = net.SplitHostPort(p.Address)
	} else if u, err := url.Parse(p.Address); err == nil {
		host = u.Hostname()
	}
	if yes, _ := a.replaced(); yes && !onThisComputer(host) {
		return errors.New("the account is read from a test address, so only addresses on this computer can be tried")
	}
	if r.Kind == ResServer {
		if _, err := o.stillThere(ctx, a, secret, r, Target{IPs: []string{host}}); err != nil {
			return fmt.Errorf("%w; check the account again", err)
		}
		return nil
	}
	found := false
	var err error
	switch a.Provider {
	case AWS:
		x, xerr := newAWS(a, secret, o)
		if xerr != nil {
			return xerr
		}
		if r.Kind == ResBucket {
			var b []byte
			var n *xn
			if b, err = x.s3(ctx, x.home, "", ""); err == nil { // the buckets of this account
				if n, err = parseXML(b); err == nil {
					for _, k := range n.all("Buckets/Bucket") {
						found = found || k.s("Name") == r.Name
					}
				}
			}
			break
		}
		var n *xn
		if n, err = x.query(ctx, "rds", r.Region, rdsV, "DescribeDBInstances", "DBInstanceIdentifier", r.Name); err == nil {
			for _, d := range n.all("DescribeDBInstancesResult/DBInstances/DBInstance") {
				found = found || strings.EqualFold(d.s("Endpoint/Address"), host)
			}
		}
	case GCP:
		c, base, cerr := o.gcpClient(a, secret)
		if cerr != nil {
			return cerr
		}
		if r.Kind == ResBucket {
			err = googlePages(ctx, c, orElse(base, "https://storage.googleapis.com")+"/storage/v1/b?project="+url.QueryEscape(a.Ref)+"&maxResults=500", func(v jv) {
				for _, b := range v.list("items") {
					found = found || b.s("name") == r.Name
				}
			})
			break
		}
		err = googlePages(ctx, c, orElse(base, "https://sqladmin.googleapis.com")+"/v1/projects/"+url.PathEscape(a.Ref)+"/instances", func(v jv) {
			for _, d := range v.list("items") {
				for _, ip := range d.list("ipAddresses") {
					found = found || d.s("name") == r.Name && ip.s("ipAddress") == host
				}
			}
		})
	case Azure:
		c, base, cerr := o.microsoftClient(a, secret, "https://management.azure.com", azureAllow)
		if cerr != nil {
			return cerr
		}
		list, id, field := "/providers/Microsoft.Storage/storageAccounts?api-version=2023-05-01", r.Attrs["in"], "properties/primaryEndpoints/blob"
		if r.Kind == ResDatabase {
			id, field = r.ID, "properties/fullyQualifiedDomainName"
			for _, k := range azureDatabases {
				if k.engine == r.Attrs["engine"] {
					list = k.path + "?api-version=" + k.version
				}
			}
		}
		err = microsoftPages(ctx, c, orElse(base, "https://management.azure.com")+"/subscriptions/"+url.PathEscape(a.Ref)+list, "nextLink", func(v jv) {
			h := strings.TrimSuffix(strings.TrimPrefix(v.s(field), "https://"), "/")
			found = found || strings.EqualFold(v.s("id"), id) && strings.EqualFold(h, host)
		})
	}
	if err == nil && !found {
		err = fmt.Errorf("%s is no longer in the account at this address; check the account again", r.Name)
	}
	return err
}

// ---------------------------------------------------------------------------
// The signed record of a check

// recorded reports whether a step is the vendor's own statement, rather than
// something Kestiro worked out.
func recorded(p Provider, s *Snapshot, e Access) bool {
	if strings.HasPrefix(e.Why, "can make itself") || strings.HasPrefix(e.Why, "can take over") {
		return false
	}
	switch e.Level {
	case LevelNetwork:
		return false // reaching a server is not breaking into it
	case LevelRead, LevelWrite, LevelAssume:
		// In AWS many policies decide together. AWS is asked instead.
		return p != AWS && e.From != Internet
	}
	return true
}

const maxAsks = 60

// confirm asks AWS itself whether the steps that lead to important systems
// are allowed, and collects every step that a vendor stated.
func (o Options) confirm(ctx context.Context, a Account, secret string, s *Snapshot, onPath func(Access) bool) []Access {
	var out []Access
	var x *awsClient
	asked := 0
	for _, e := range s.Access {
		if !onPath(e) {
			continue
		}
		if recorded(s.Provider, s, e) {
			out = append(out, e)
			continue
		}
		if s.Provider != AWS || !strings.HasPrefix(e.From, "arn:") || asked >= maxAsks || s.identity(e.From) == nil {
			continue
		}
		action, target := "", e.To
		switch e.Level {
		case LevelAssume:
			action = "sts:AssumeRole"
		case LevelRead, LevelWrite:
			r := s.resource(e.To)
			if r == nil {
				continue
			}
			switch {
			case r.Kind == ResSecret:
				action = "secretsmanager:GetSecretValue"
			case r.Kind == ResBucket && e.Level == LevelRead:
				action, target = "s3:GetObject", e.To+"/*"
			case r.Kind == ResBucket:
				action, target = "s3:PutObject", e.To+"/*"
			}
		}
		if action == "" {
			continue
		}
		if x == nil {
			var err error
			if x, err = newAWS(a, secret, o); err != nil {
				return out
			}
		}
		asked++
		n, err := x.query(ctx, "iam", x.home, iamV, "SimulatePrincipalPolicy", "PolicySourceArn", e.From, "ActionNames.member.1", action, "ResourceArns.member.1", target)
		if err != nil {
			continue
		}
		if n.s("SimulatePrincipalPolicyResult/EvaluationResults/member/EvalDecision") == "allowed" {
			e.Why = "AWS itself says that " + action + " is allowed"
			out = append(out, e)
		}
	}
	// The vendor itself lists what each supplier was given.
	for _, gr := range s.Grants {
		for _, to := range gr.Reaches {
			if to == s.AccountNode() && gr.Level != LevelAdmin {
				continue
			}
			out = append(out, Access{From: supplierNode(gr.Supplier), To: to, Why: s.Provider.Label() + " lists the access of " + gr.App})
		}
	}
	for i := range s.Resources {
		if r := &s.Resources[i]; r.Kind == ResServer && r.Attrs["ip"] != "" {
			out = append(out, Access{From: r.ID, To: r.ID, Level: "is", Why: "it has the address " + r.Attrs["ip"]})
		}
	}
	return out
}

func (e *Engine) proofDir(a Account) string { return filepath.Join(e.Dir, "accounts-proof", a.ID) }

// sign writes files to a fresh folder and signs it.
func (e *Engine) sign(ctx context.Context, a Account, name, kind string, files map[string][]byte) (string, error) {
	if e.Signer == nil {
		return "", nil
	}
	sg, err := e.Signer(ctx)
	if err != nil {
		return "", err
	}
	parent := e.proofDir(a)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(parent, name+"-")
	if err != nil {
		return "", err
	}
	for f, b := range files {
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o600); err != nil {
			return "", err
		}
	}
	if _, err := evidence.Bundle(dir, evidence.Predicate{Tool: "kestiro", ToolVersion: core.Version, Kind: kind}, sg); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// remember stores where the proof of a step is, and removes the one before.
func (s *Store) remember(ctx context.Context, accountID, step, dir string) error {
	var old string
	_ = s.DB.QueryRowContext(ctx, `SELECT dir FROM posture_proofs WHERE account_id=? AND step=?`, accountID, step).Scan(&old)
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO posture_proofs(account_id, step, dir, at) VALUES(?,?,?,?) ON CONFLICT(account_id, step) DO UPDATE SET dir=excluded.dir, at=excluded.at`, accountID, step, dir, ts(s.now())); err != nil {
		return err
	}
	if old != "" && old != dir && strings.Contains(filepath.ToSlash(old), "/accounts-proof/"+accountID+"/") {
		_ = os.RemoveAll(old)
	}
	return nil
}

const recordStep = "record"

// Proofs lists the signed records of every account.
func (s *Store) Proofs(ctx context.Context) (map[string]AccountProofs, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT account_id, step, dir FROM posture_proofs`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]AccountProofs{}
	for rows.Next() {
		var id, step, dir string
		if err := rows.Scan(&id, &step, &dir); err != nil {
			return nil, err
		}
		p := out[id]
		if step == recordStep {
			p.Record = dir
		} else {
			if p.Steps == nil {
				p.Steps = map[string]string{}
			}
			p.Steps[step] = dir
		}
		out[id] = p
	}
	return out, rows.Err()
}

// ownFindings is the list of findings, trusting the key of this computer too.
// On a new install that key is made with the first proof, after the list was
// opened.
func (e *Engine) ownFindings(ctx context.Context) (*findings.Store, error) {
	sg, err := e.Signer(ctx)
	if err != nil {
		return nil, err
	}
	return findings.New(e.Store.DB, findings.Options{Trusted: append(slices.Clone(e.Findings.Trusted()), sg.Pub), Now: e.Store.Now}), nil
}

// signRecord signs what the vendor stated about the steps that lead to
// important systems.
func (e *Engine) signRecord(ctx context.Context, a Account, secret string, sn *Snapshot) error {
	if e.Signer == nil {
		return nil
	}
	leads := leadsTo(sn)
	steps := e.Options.confirm(ctx, a, secret, sn, func(x Access) bool { return leads[x.To] })
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	b, err := json.MarshalIndent(Facts{Account: sn.AccountNode(), TakenAt: sn.TakenAt, Steps: steps}, "", " ")
	if err != nil {
		return err
	}
	dir, err := e.sign(ctx, a, "check", RecordKind, map[string][]byte{factsFile: b})
	if err != nil || dir == "" {
		return err
	}
	return e.Store.remember(ctx, a.ID, recordStep, dir)
}

// leadsTo marks everything from which an important system can be reached.
func leadsTo(s *Snapshot) map[string]bool {
	into := map[string][]string{}
	for _, e := range s.Access {
		into[e.To] = append(into[e.To], e.From)
	}
	m := map[string]bool{s.AccountNode(): true}
	queue := []string{s.AccountNode()}
	add := func(id string) {
		if !m[id] {
			m[id] = true
			queue = append(queue, id)
		}
	}
	for _, r := range s.Resources {
		if r.Critical {
			add(r.ID)
		}
	}
	for _, h := range s.Data {
		add(h.Resource)
	}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		for _, f := range into[id] {
			add(f)
		}
	}
	return m
}

// ---------------------------------------------------------------------------
// Trying a step

// Probe is one harmless try: open a public place without signing in, or open
// a connection to a port and close it again.
type Probe struct {
	Issue Issue `json:"-"`
	// Address is what is tried.
	Address string `json:"address"`
	// tcp or https
	Way string `json:"way"`
	To  string `json:"to"` // the resource
}

// ProbesFor lists what can be tried to confirm an issue.
func ProbesFor(sn *Snapshot, a Account, i Issue) []Probe {
	on, _, _ := strings.Cut(i.On, "#")
	r := sn.resource(on)
	if r == nil {
		return nil
	}
	var out []Probe
	switch i.Check {
	case "storage-public": // that strangers can also write is never tried
		if u := publicAddress(sn.Provider, a, r); u != "" {
			out = append(out, Probe{Issue: i, Address: u, Way: "https", To: r.ID})
		}
	case "database-public":
		if h := r.Attrs["host"]; h != "" && r.Attrs["port"] != "" {
			out = append(out, Probe{Issue: i, Address: net.JoinHostPort(h, r.Attrs["port"]), Way: "tcp", To: r.ID})
		}
	case "network-admin", "network-database", "network-all":
		names := adminPorts
		if i.Check == "network-database" {
			names = databasePorts
		}
		var ports []int
		for n := range names {
			for _, p := range r.Ports {
				if p.From <= n && n <= p.To && p.Proto != "udp" {
					ports = append(ports, n)
					break
				}
			}
		}
		sort.Ints(ports)
		for j := range sn.Resources {
			s := &sn.Resources[j]
			if s.Kind != ResServer || s.Attrs["ip"] == "" {
				continue
			}
			uses := containsAny(strings.Split(s.Attrs["groups"], ","), r.Attrs["group"]) && r.Attrs["group"] != ""
			if !uses && !(r.Attrs["group"] == "" && len(common(s.Ports, r.Ports)) > 0) {
				continue
			}
			if v := r.Attrs["opens_on"]; v != "" && !slices.Contains(strings.Split(v, ","), s.Name) {
				continue
			}
			for _, p := range ports {
				if !uses && len(common(s.Ports, []Port{{From: p, To: p}})) == 0 {
					continue // another rule closes it on this server
				}
				if len(out) < 12 {
					out = append(out, Probe{Issue: i, Address: net.JoinHostPort(s.Attrs["ip"], strconv.Itoa(p)), Way: "tcp", To: s.ID})
				}
			}
		}
	}
	return out
}

// publicAddress is where a stranger would look for the content of a bucket.
func publicAddress(p Provider, a Account, r *Resource) string {
	switch p {
	case AWS:
		if a.Config.BaseURL != "" {
			return strings.TrimRight(a.Config.BaseURL, "/") + "/" + url.PathEscape(r.Name) + "?list-type=2&max-keys=1"
		}
		if strings.Contains(r.Name, ".") {
			return "https://s3." + r.Region + ".amazonaws.com/" + url.PathEscape(r.Name) + "?list-type=2&max-keys=1"
		}
		return "https://" + r.Name + ".s3." + r.Region + ".amazonaws.com/?list-type=2&max-keys=1"
	case GCP:
		return orElse(strings.TrimRight(a.Config.BaseURL, "/"), "https://storage.googleapis.com") + "/storage/v1/b/" + url.PathEscape(r.Name) + "/o?maxResults=1"
	case Azure:
		h := r.Attrs["host"]
		if h == "" {
			return ""
		}
		if !strings.Contains(h, "://") {
			h = "https://" + h
		}
		return h + "/" + url.PathEscape(r.Attrs["container"]) + "?restype=container&comp=list&maxresults=1"
	}
	return ""
}

// Tried is the result of trying one probe.
type Tried struct {
	Address string `json:"address"`
	Open    bool   `json:"open"`
	Result  string `json:"result"`
	Folder  string `json:"folder,omitempty"`
}

// Outcome is the result of trying to confirm a finding.
type Outcome struct {
	Finding   string  `json:"finding"`
	Confirmed bool    `json:"confirmed"`
	Tried     []Tried `json:"tried"`
	Message   string  `json:"message"`
}

// Scope decides whether an account may be tested, and returns the reason when
// it may not.
type Scope func(ctx context.Context, target string) error

// Prove tries a finding from outside, the way a stranger would, and confirms
// it when that works. Nothing is changed and no content is kept. It needs an
// account whose ownership is proven.
func (e *Engine) Prove(ctx context.Context, ref, finding string, scope Scope) (*Outcome, error) {
	a, err := e.Store.Account(ctx, ref)
	if err != nil {
		return nil, err
	}
	sn, err := e.Store.Snapshot(ctx, a.ID)
	if err != nil {
		return nil, err
	}
	if sn == nil {
		return nil, core.Usage("check the account first")
	}
	var is *Issue
	for i := range sn.Issues {
		if strings.EqualFold(sn.Issues[i].Finding, finding) {
			is = &sn.Issues[i]
		}
	}
	if is == nil {
		return nil, core.Usage("the last check of %s has no finding %s", orElse(a.Name, a.Ref), finding)
	}
	probes := ProbesFor(sn, a, *is)
	if len(probes) == 0 {
		return nil, core.Usage("%s cannot be tried from outside without a risk. It stays Likely until a person confirms it", finding)
	}
	if a.Target() == "" || scope == nil {
		return nil, core.Refused("only cloud accounts whose ownership is proven can be tried")
	}
	if err := scope(ctx, a.Target()); err != nil {
		return nil, err
	}
	if e.Signer == nil {
		return nil, errors.New("there is no key to sign the proof with")
	}
	p, err := e.project(ctx, a)
	if err != nil {
		return nil, err
	}
	list, err := e.ownFindings(ctx)
	if err != nil {
		return nil, err
	}
	secret, err := e.secret(ctx, a)
	if err != nil {
		return nil, err
	}
	in := input(sn, *is)
	tried := 0
	out := &Outcome{Finding: is.Finding}
	for _, pr := range probes {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		if err := e.Options.stillOurs(ctx, a, secret, sn, pr); err != nil {
			if ctx.Err() != nil {
				return nil, context.Cause(ctx)
			}
			out.Tried = append(out.Tried, Tried{Address: pr.Address, Result: "not tried: " + plainError(err)})
			continue
		}
		tried++
		t, record := e.Options.try(ctx, pr, a)
		if t.Open {
			res, err := json.MarshalIndent(map[string]any{
				"finding": map[string]string{"rule": in.RuleID, "file": in.Location.File},
				"account": sn.AccountNode(), "resource": pr.To, "address": pr.Address, "at": e.Store.now(), "result": t.Result,
			}, "", " ")
			if err != nil {
				return nil, err
			}
			dir, err := e.sign(ctx, a, "proof", "finding-proof", map[string][]byte{factsFile: res, "exchange.txt": []byte(record)})
			if err != nil {
				return nil, err
			}
			t.Folder = dir
			if !out.Confirmed {
				if _, _, err := list.Verify(ctx, p.ID, is.Finding, dir, e.Actor); err != nil {
					return nil, err
				}
				out.Confirmed = true
			}
			if pr.Way == "https" {
				if err := e.Store.remember(ctx, a.ID, edgeKey(Internet, pr.To, orElse(sn.resource(pr.To).Public, LevelRead)), dir); err != nil {
					return nil, err
				}
			}
		}
		out.Tried = append(out.Tried, t)
		if out.Confirmed {
			break
		}
	}
	switch {
	case out.Confirmed:
		out.Message = "Confirmed: it works from outside, without signing in."
	case tried == 0:
		out.Message = "Not tried: " + strings.TrimPrefix(out.Tried[0].Result, "not tried: ") + "."
	default:
		out.Message = "Not reproduced: it did not work from this computer. Something in between may block it, so the finding stays Likely."
	}
	return out, nil
}

var listedName = regexp.MustCompile(`(?s)(<Key>|<Name>|"name"\s*:\s*")[^<"]*`)

// try makes one request or one connection, the way a stranger would.
func (o Options) try(ctx context.Context, p Probe, a Account) (Tried, string) {
	t := Tried{Address: p.Address}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if p.Way == "tcp" {
		c, err := (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, "tcp", p.Address)
		if err != nil {
			t.Result = "no connection"
			return t, ""
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		b := make([]byte, 200)
		n, _ := c.Read(b)
		t.Open, t.Result = true, "the connection was accepted"
		greeting := strings.Map(func(r rune) rune {
			if r < 32 || r > 126 {
				return '.'
			}
			return r
		}, string(b[:n]))
		return t, "connect " + p.Address + "\nresult: accepted\nfirst " + strconv.Itoa(n) + " bytes from the server: " + greeting + "\nclosed without sending anything\n"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.Address, nil)
	if err != nil {
		t.Result = "the address cannot be used"
		return t, ""
	}
	req.Header.Set("User-Agent", "Kestiro")
	if strings.Contains(p.Address, "comp=list") {
		req.Header.Set("x-ms-version", "2021-08-06")
	}
	res, err := o.http().Do(req)
	if err != nil {
		t.Result = "no answer"
		return t, ""
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	lists := strings.Contains(string(body), "ListBucketResult") || strings.Contains(string(body), "EnumerationResults") || strings.Contains(string(body), "storage#objects")
	t.Open = res.StatusCode == 200 && lists
	t.Result = "status " + strconv.Itoa(res.StatusCode)
	if t.Open {
		t.Result += ", the list of files was given to a stranger"
	}
	sum := sha256.Sum256(body)
	shown := listedName.ReplaceAllString(string(body), "${1}[name removed]")
	return t, "GET " + p.Address + "\nno sign-in was sent\n\nstatus: " + res.Status + "\ncontent type: " + res.Header.Get("Content-Type") + "\nsha256 of the answer: " + hex.EncodeToString(sum[:]) + "\nanswer, without the names of files:\n" + clip(shown, 4000) + "\n"
}
