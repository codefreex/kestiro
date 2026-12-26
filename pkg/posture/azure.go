// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// azureSecretRead matches paths that answer with keys or secrets. Azure asks
// for those with POST, but the list also covers any later GET form.
var azureSecretRead = regexp.MustCompile(`(?i)/(listKeys|listAccountSas|listServiceSas|listClusterAdminCredential|listClusterUserCredential|regenerateKey|listCredentials|retrieve)$`)

func azureAllow(req *http.Request, _ []byte) error {
	if req.Method != http.MethodGet || azureSecretRead.MatchString(req.URL.Path) {
		return ErrNotARead
	}
	return nil
}

// microsoftToken signs in to Azure or Microsoft Graph.
func (o Options) microsoftToken(ctx context.Context, a Account, secret, base, resource string) (string, time.Duration, error) {
	if secret == "" || a.Config.UseCLI {
		args := []string{"account", "get-access-token", "--resource", resource, "--output", "json"}
		if a.Config.Directory != "" {
			args = append(args, "--tenant", a.Config.Directory)
		}
		out, err := runTool(ctx, "az", args...)
		if err != nil {
			return "", 0, errors.New("no Microsoft sign-in was found on this computer. Run az login, or connect with an app registration")
		}
		v, err := parseJSON(out)
		if err != nil {
			return "", 0, errors.New("the Azure command line gave no token")
		}
		return v.s("accessToken"), 30 * time.Minute, nil
	}
	v, err := postForm(ctx, o.http(), orElse(base, "https://login.microsoftonline.com")+"/"+url.PathEscape(a.Config.Directory)+"/oauth2/v2.0/token",
		url.Values{"grant_type": {"client_credentials"}, "client_id": {a.Config.ClientID}, "client_secret": {secret}, "scope": {strings.TrimRight(resource, "/") + "/.default"}})
	if err != nil {
		return "", 0, err
	}
	return v.s("access_token"), time.Duration(v.n("expires_in")) * time.Second, nil
}

type azureCollector struct {
	*Client
	base  string
	s     *Snapshot
	acc   Account
	o     Options
	nsg   map[string]*azNSG // lower-case id
	roles map[string]azRole // role definition id to what it allows
	ips   map[string]string // public address id to address
	basic map[string]bool   // addresses of the old kind, open unless a rule closes them
}

type azNSG struct{ ports []Port }

type azRole struct {
	name                   string
	actions, notActions    []string
	dataActions, notDataAc []string
}

func (o Options) microsoftClient(a Account, secret, resource string, allow func(*http.Request, []byte) error) (*Client, string, error) {
	base := ""
	if a.Config.BaseURL != "" {
		b, err := checkBase(a.Config.BaseURL)
		if err != nil {
			return nil, "", err
		}
		base = b
	}
	b := &bearer{now: o.now(), fetch: func(ctx context.Context) (string, time.Duration, error) {
		return o.microsoftToken(ctx, a, secret, base, resource)
	}}
	return &Client{HTTP: o.http(), Allow: allow, Sign: b.sign, Every: o.every(30)}, base, nil
}

func (o Options) collectAzure(ctx context.Context, a Account, secret string) (*Snapshot, error) {
	cl, base, err := o.microsoftClient(a, secret, "https://management.azure.com", azureAllow)
	if err != nil {
		return nil, err
	}
	c := &azureCollector{Client: cl, base: orElse(base, "https://management.azure.com"), acc: a, o: o, nsg: map[string]*azNSG{}, roles: map[string]azRole{}, ips: map[string]string{}, basic: map[string]bool{}}
	v, err := c.Get(ctx, c.url("", "2022-12-01"))
	if err != nil {
		return nil, err
	}
	c.s = newSnapshot(a, o.now()())
	s := c.s
	r := Resource{ID: s.AccountNode(), Kind: ResAccount, Name: "Azure subscription " + orElse(v.s("displayName"), a.Ref), Tags: v.strMap("tags")}
	r.attr("directory", v.s("tenantId"))
	s.Resources = append(s.Resources, r)
	c.storage(ctx)
	c.network(ctx)
	c.servers(ctx)
	c.databases(ctx)
	c.vaults(ctx)
	c.clusters(ctx)
	c.logs(ctx)
	c.access(ctx)
	s.Calls = c.Calls()
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	return s, nil
}

func (c *azureCollector) url(path, version string) string {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return c.base + "/subscriptions/" + url.PathEscape(c.acc.Ref) + path + sep + "api-version=" + version
}

// list walks the pages of an Azure list. The address of the next page comes
// from the answer, so it must be on the same host.
func (c *azureCollector) list(ctx context.Context, addr string, f func(jv)) error {
	return microsoftPages(ctx, c.Client, addr, "nextLink", f)
}

func microsoftPages(ctx context.Context, c *Client, addr, next string, f func(jv)) error {
	first, err := url.Parse(addr)
	if err != nil {
		return err
	}
	for i := 0; i < maxPages; i++ {
		v, err := c.Get(ctx, addr)
		if err != nil {
			return err
		}
		for _, x := range v.list("value") {
			f(x)
		}
		m, _ := v.v.(map[string]any)
		addr, _ = m[next].(string)
		if addr == "" {
			return nil
		}
		u, err := url.Parse(addr)
		if err != nil || !strings.EqualFold(u.Host, first.Host) || u.Scheme != first.Scheme {
			return errors.New("the vendor pointed to another host for the next page")
		}
	}
	return errors.New("the list is longer than Kestiro reads")
}

func azRes(kind string, v jv) Resource {
	return Resource{ID: v.s("id"), Kind: kind, Name: v.s("name"), Region: v.s("location"), Tags: v.strMap("tags")}
}

// azAllowsAll reports whether a resource lets in every network. Azure leaves the
// setting out when nobody changed it, and then it does.
func azAllowsAll(defaultAction string) bool {
	return defaultAction == "" || strings.EqualFold(defaultAction, "Allow")
}

func (c *azureCollector) storage(ctx context.Context) {
	s := c.s
	var accts []jv
	err := c.list(ctx, c.url("/providers/Microsoft.Storage/storageAccounts", "2023-05-01"), func(v jv) { accts = append(accts, v) })
	if !s.done("storage", "Storage accounts", err) {
		return
	}
	for _, a := range accts {
		p := a.at("properties")
		public, known := p.known("allowBlobPublicAccess")
		network := !strings.EqualFold(p.s("publicNetworkAccess"), "Disabled") && azAllowsAll(p.s("networkAcls/defaultAction"))
		r := azRes(ResBucket, a)
		r.attr("account", "yes")
		r.attr("host", strings.TrimSuffix(strings.TrimPrefix(p.s("primaryEndpoints/blob"), "https://"), "/"))
		r.flag("public_blocked", known && !public)
		if v, ok := p.known("supportsHttpsTrafficOnly"); ok {
			r.flag("tls_only", v)
		}
		if t := p.s("minimumTlsVersion"); t != "" {
			r.flag("tls_new", t != "TLS1_0" && t != "TLS1_1")
		}
		if v, ok := p.known("allowSharedKeyAccess"); ok {
			r.flag("shared_keys", v)
		} else {
			r.flag("shared_keys", true)
		}
		r.flag("network_open", network)
		made := p.t("keyCreationTime/key1")
		r.attr("changed", ts(made))
		s.Resources = append(s.Resources, r)
		err := c.list(ctx, c.base+a.s("id")+"/blobServices/default/containers?api-version=2023-05-01", func(b jv) {
			x := Resource{ID: b.s("id"), Kind: ResBucket, Name: a.s("name") + "/" + b.s("name"), Region: a.s("location"), Tags: a.strMap("tags")}
			x.attr("in", a.s("id"))
			x.attr("host", r.Attrs["host"])
			x.attr("container", b.s("name"))
			if l := b.s("properties/publicAccess"); l != "" && !strings.EqualFold(l, "None") && (public || !known) && network {
				// Older accounts do not have the switch, and Azure lets
				// their public containers stay public.
				x.Public = LevelRead
				x.PublicWhy = "its access level is " + l + ", and the storage account allows public access"
			}
			s.Resources = append(s.Resources, x)
		})
		if err != nil && !notFound(err) {
			s.done("storage", "The containers of "+a.s("name"), err)
		}
	}
}

func (c *azureCollector) network(ctx context.Context) {
	s := c.s
	err := c.list(ctx, c.url("/providers/Microsoft.Network/networkSecurityGroups", "2024-01-01"), func(v jv) {
		r := azRes(ResFirewall, v)
		g := &azNSG{}
		// Rules with a lower number win. Only allow rules that no earlier
		// rule closes for everyone are reported.
		type rule struct {
			prio  int
			allow bool
			ports []Port
		}
		var rules []rule
		for _, x := range v.list("properties/securityRules") {
			p := x.at("properties")
			if !strings.EqualFold(p.s("direction"), "Inbound") || strings.EqualFold(p.s("protocol"), "Icmp") {
				continue
			}
			from := append(p.strs("sourceAddressPrefixes"), p.strs("sourceAddressPrefix")...)
			open := ""
			for _, a := range from {
				if everyone(a) {
					open = a
				}
			}
			if open == "" {
				continue
			}
			ru := rule{prio: p.n("priority"), allow: strings.EqualFold(p.s("access"), "Allow")}
			for _, pr := range append(p.strs("destinationPortRanges"), p.strs("destinationPortRange")...) {
				ru.ports = append(ru.ports, portRange(pr, strings.ReplaceAll(p.s("protocol"), "*", "all"), open))
			}
			rules = append(rules, ru)
		}
		for _, ru := range rules {
			if !ru.allow {
				continue
			}
			for _, p := range ru.ports {
				closed := false
				for _, d := range rules {
					if d.allow || d.prio >= ru.prio {
						continue
					}
					for _, q := range d.ports {
						closed = closed || q.From <= p.From && q.To >= p.To && (q.Proto == "all" || q.Proto == p.Proto)
					}
				}
				if !closed {
					g.ports = append(g.ports, p)
				}
			}
		}
		r.Ports = g.ports
		c.nsg[strings.ToLower(r.ID)] = g
		s.Resources = append(s.Resources, r)
	})
	if !s.done("network", "Firewall rules (network security groups)", err) {
		return
	}
	s.done("servers", "Public addresses", c.list(ctx, c.url("/providers/Microsoft.Network/publicIPAddresses", "2024-01-01"), func(v jv) {
		ip := orElse(v.s("properties/ipAddress"), "assigned")
		c.ips[strings.ToLower(v.s("id"))] = ip
		c.basic[ip] = strings.EqualFold(orElse(v.s("sku/name"), "Basic"), "Basic")
	}))
}

func (c *azureCollector) servers(ctx context.Context) {
	s := c.s
	type nic struct {
		nsg, ip string
		subnet  string
	}
	nics := map[string]nic{}
	subnets := map[string]string{}
	s.done("servers", "Networks", c.list(ctx, c.url("/providers/Microsoft.Network/virtualNetworks", "2024-01-01"), func(v jv) {
		for _, sn := range v.list("properties/subnets") {
			subnets[strings.ToLower(sn.s("id"))] = strings.ToLower(sn.s("properties/networkSecurityGroup/id"))
		}
	}))
	s.done("servers", "Network cards", c.list(ctx, c.url("/providers/Microsoft.Network/networkInterfaces", "2024-01-01"), func(v jv) {
		n := nic{nsg: strings.ToLower(v.s("properties/networkSecurityGroup/id"))}
		for _, i := range v.list("properties/ipConfigurations") {
			if ip := i.s("properties/publicIPAddress/id"); ip != "" {
				n.ip = c.ips[strings.ToLower(ip)]
			}
			n.subnet = strings.ToLower(i.s("properties/subnet/id"))
		}
		nics[strings.ToLower(v.s("id"))] = n
	}))
	s.done("servers", "Servers", c.list(ctx, c.url("/providers/Microsoft.Compute/virtualMachines", "2024-03-01"), func(v jv) {
		r := azRes(ResServer, v)
		for _, n := range v.list("properties/networkProfile/networkInterfaces") {
			x := nics[strings.ToLower(n.s("id"))]
			if x.ip == "" {
				continue
			}
			r.attr("ip", x.ip)
			// A server is open where both its own rules and those of its
			// network let traffic in.
			sets := []*azNSG{}
			for _, g := range []string{x.nsg, subnets[x.subnet]} {
				if g != "" && c.nsg[g] != nil {
					sets = append(sets, c.nsg[g])
				}
			}
			switch len(sets) {
			case 0:
				// Azure closes an address of the standard kind until a rule
				// opens it. Only the old basic kind is open without one.
				if c.basic[x.ip] {
					r.Ports = append(r.Ports, Port{From: 0, To: 65535, Proto: "all", Source: "Internet"})
					r.flag("no_firewall", true)
				}
			case 1:
				r.Ports = append(r.Ports, sets[0].ports...)
			default:
				r.Ports = append(r.Ports, common(sets[0].ports, sets[1].ports)...)
			}
		}
		if id := v.s("identity/principalId"); id != "" {
			r.attr("role", id)
		}
		s.Resources = append(s.Resources, r)
	}))
	s.done("disks", "Disks", c.list(ctx, c.url("/providers/Microsoft.Compute/disks", "2024-03-02"), func(v jv) {
		r := azRes(ResDisk, v)
		if t := v.s("properties/encryption/type"); t != "" {
			r.flag("encrypted", true) // Azure encrypts every managed disk
		}
		if v.s("properties/networkAccessPolicy") != "" {
			r.flag("export_open", strings.EqualFold(v.s("properties/networkAccessPolicy"), "AllowAll") && !strings.EqualFold(v.s("properties/publicNetworkAccess"), "Disabled"))
		}
		s.Resources = append(s.Resources, r)
	}))
}

func common(a, b []Port) (out []Port) {
	for _, x := range a {
		for _, y := range b {
			if from, to := max(x.From, y.From), min(x.To, y.To); from <= to {
				out = append(out, Port{From: from, To: to, Proto: x.Proto, Source: x.Source})
			}
		}
	}
	return out
}

// azureWide reports whether a range of addresses is (almost) the whole
// internet: 0.0.0.0-255.255.255.255, or the usual 1.0.0.0-223.255.255.255.
func azureWide(from, to string) bool {
	a, err := netip.ParseAddr(from)
	b, err2 := netip.ParseAddr(to)
	return err == nil && err2 == nil && a.Is4() && b.Is4() && a.As4()[0] <= 1 && b.As4()[0] >= 223
}

// firewallOpen reads the address rules of a database server.
func (c *azureCollector) firewallOpen(ctx context.Context, id, version string) (all, azure bool, err error) {
	err = c.list(ctx, c.base+id+"/firewallRules?api-version="+version, func(v jv) {
		from, to := v.s("properties/startIpAddress"), v.s("properties/endIpAddress")
		switch {
		case from == "0.0.0.0" && to == "0.0.0.0":
			azure = true
		case azureWide(from, to):
			all = true
		}
	})
	return all, azure, err
}

var azureDatabases = []struct {
	path, version, engine string
	port                  int
}{
	{"/providers/Microsoft.Sql/servers", "2023-08-01-preview", "sqlserver", 1433},
	{"/providers/Microsoft.DBforPostgreSQL/flexibleServers", "2023-12-01-preview", "postgres", 5432},
	{"/providers/Microsoft.DBforMySQL/flexibleServers", "2023-12-30", "mysql", 3306},
}

func (c *azureCollector) databases(ctx context.Context) {
	s := c.s
	for _, k := range azureDatabases {
		var list []jv
		if !s.done("databases", "Databases ("+k.engine+")", c.list(ctx, c.url(k.path, k.version), func(v jv) { list = append(list, v) })) {
			continue
		}
		for _, v := range list {
			r := azRes(ResDatabase, v)
			p := v.at("properties")
			r.attr("engine", k.engine)
			r.attr("port", strconv.Itoa(k.port))
			r.attr("host", p.s("fullyQualifiedDomainName"))
			pub := !strings.EqualFold(orElse(p.s("publicNetworkAccess"), p.s("network/publicNetworkAccess")), "Disabled")
			r.flag("public_address", pub)
			if t := orElse(p.s("minimalTlsVersion"), p.s("minimumTlsVersion")); t != "" {
				r.flag("tls_new", t != "1.0" && t != "1.1")
			}
			if d := p.s("backup/backupRetentionDays"); d != "" {
				r.flag("backed_up", p.n("backup/backupRetentionDays") > 0)
			}
			if pub {
				all, az, err := c.firewallOpen(ctx, v.s("id"), k.version)
				if s.done("databases", "The firewall of "+r.Name, err) {
					if all {
						r.Ports = []Port{{From: k.port, To: k.port, Proto: "tcp", Source: "0.0.0.0/0"}}
					}
					r.flag("open_to_azure", az)
				}
			}
			s.Resources = append(s.Resources, r)
		}
	}
}

const maxVaultKeys = 200

func (c *azureCollector) vaults(ctx context.Context) {
	s := c.s
	var list []jv
	if !s.done("vaults", "Key vaults", c.list(ctx, c.url("/providers/Microsoft.KeyVault/vaults", "2023-07-01"), func(v jv) { list = append(list, v) })) {
		return
	}
	for _, v := range list {
		r := azRes(ResVault, v)
		p := v.at("properties")
		r.attr("host", strings.TrimSuffix(strings.TrimPrefix(p.s("vaultUri"), "https://"), "/"))
		r.flag("network_open", !strings.EqualFold(p.s("publicNetworkAccess"), "Disabled") && azAllowsAll(p.s("networkAcls/defaultAction")))
		r.flag("delete_protected", p.b("enablePurgeProtection"))
		if x, ok := p.known("enableRbacAuthorization"); ok && !x {
			for _, ap := range p.list("accessPolicies") {
				who := ap.s("objectId")
				l := ap.strs("permissions/secrets")
				for _, x := range l {
					if x = strings.ToLower(x); x == "get" || x == "all" {
						s.access(who, r.ID, LevelRead, "allowed by the vault's own access list")
						c.person(who, "", "")
					}
				}
			}
		}
		s.Resources = append(s.Resources, r)
		// Only names and dates are read here, never the values.
		var keys []jv
		err := c.list(ctx, c.base+v.s("id")+"/keys?api-version=2023-07-01", func(k jv) { keys = append(keys, k) })
		if len(keys) > maxVaultKeys {
			s.gap("The keys in "+r.Name, fmt.Errorf("the first %d of %d were read", maxVaultKeys, len(keys)))
			s.Read["vaults"] = false
			keys = keys[:maxVaultKeys]
		}
		for _, k := range keys {
			// The list has only names. Size, kind and replacement rule come
			// with the key itself; the key material never does.
			one, kerr := c.Get(ctx, c.base+k.s("id")+"?api-version=2023-07-01")
			if kerr != nil {
				err = orErr(err, kerr)
				break
			}
			x := Resource{ID: k.s("id"), Kind: ResKey, Name: r.Name + "/" + k.s("name"), Region: r.Region}
			kp := one.at("properties")
			if n := kp.n("keySize"); n > 0 {
				x.flag("strong", n >= 2048 || strings.HasPrefix(kp.s("kty"), "EC"))
			}
			rotates := kp.s("attributes/exp") != ""
			for _, a := range kp.list("rotationPolicy/lifetimeActions") {
				rotates = rotates || strings.EqualFold(a.s("action/type"), "rotate")
			}
			x.flag("rotated", rotates)
			s.Resources = append(s.Resources, x)
		}
		if err != nil && !notFound(err) {
			s.done("vaults", "The keys in "+r.Name, err)
		}
	}
}

func (c *azureCollector) clusters(ctx context.Context) {
	s := c.s
	s.done("clusters", "Kubernetes clusters", c.list(ctx, c.url("/providers/Microsoft.ContainerService/managedClusters", "2024-05-01"), func(v jv) {
		r := azRes(ResCluster, v)
		p := v.at("properties")
		r.attr("version", p.s("kubernetesVersion"))
		r.attr("host", p.s("fqdn"))
		open := !p.b("apiServerAccessProfile/enablePrivateCluster") && len(p.strs("apiServerAccessProfile/authorizedIPRanges")) == 0
		r.flag("api_public", open)
		if open {
			r.Ports = []Port{{From: 443, To: 443, Proto: "tcp", Source: "0.0.0.0/0"}}
		}
		r.flag("old_sign_in", !p.b("disableLocalAccounts"))
		if x, ok := p.known("enableRBAC"); ok {
			r.flag("rights_checked", x)
		}
		r.attr("role", orElse(p.s("identityProfile/kubeletidentity/objectId"), v.s("identity/principalId")))
		s.Resources = append(s.Resources, r)
	}))
}

func (c *azureCollector) logs(ctx context.Context) {
	on := false
	err := c.list(ctx, c.url("/providers/Microsoft.Insights/diagnosticSettings", "2021-05-01-preview"), func(v jv) {
		for _, l := range v.list("properties/logs") {
			on = on || l.b("enabled") && strings.EqualFold(l.s("category"), "Administrative")
		}
	})
	if c.s.done("audit", "Whether the record of changes is kept", err) {
		c.s.resource(c.s.AccountNode()).flag("audit_log", on)
	}
}

func azMatch(patterns []string, action string) bool { return anyWild(patterns, action) }

func (r azRole) can(action string) bool {
	return azMatch(r.actions, action) && !azMatch(r.notActions, action)
}
func (r azRole) canData(action string) bool {
	return azMatch(r.dataActions, action) && !azMatch(r.notDataAc, action)
}

// person adds an identity that Azure names only by its id.
func (c *azureCollector) person(id, kind, _ string) *Identity {
	if x := c.s.identity(id); x != nil {
		return x
	}
	k := map[string]string{"User": IDHuman, "Group": IDGroup, "ServicePrincipal": IDApp, "ForeignGroup": IDGuest}[kind]
	c.s.Identities = append(c.s.Identities, Identity{ID: id, Kind: orElse(k, IDApp), Name: id, Active: true})
	return &c.s.Identities[len(c.s.Identities)-1]
}

func (c *azureCollector) access(ctx context.Context) {
	s := c.s
	if !s.done("rights", "What each role allows", c.list(ctx, c.url("/providers/Microsoft.Authorization/roleDefinitions", "2022-04-01"), func(v jv) {
		r := azRole{name: v.s("properties/roleName")}
		for _, p := range v.list("properties/permissions") {
			r.actions = append(r.actions, p.strs("actions")...)
			r.notActions = append(r.notActions, p.strs("notActions")...)
			r.dataActions = append(r.dataActions, p.strs("dataActions")...)
			r.notDataAc = append(r.notDataAc, p.strs("notDataActions")...)
		}
		c.roles[strings.ToLower(last(v.s("id")))] = r
	})) {
		return
	}
	openEdges(s)
	node := s.AccountNode()
	sub := "/subscriptions/" + strings.ToLower(c.acc.Ref)
	s.done("rights", "Who has which role", c.list(ctx, c.url("/providers/Microsoft.Authorization/roleAssignments", "2022-04-01"), func(v jv) {
		p := v.at("properties")
		role := c.roles[strings.ToLower(last(p.s("roleDefinitionId")))]
		id := c.person(p.s("principalId"), p.s("principalType"), "")
		scope := strings.ToLower(p.s("scope"))
		wide := scope == "/" || scope == sub || strings.HasPrefix(scope, "/providers/microsoft.management/")
		full := role.can("Microsoft.Authorization/roleAssignments/write")
		switch {
		case wide && full:
			id.Admin, id.Standing = true, true
			id.AdminVia = append(id.AdminVia, role.name)
			s.access(id.ID, node, LevelAdmin, "administrator through "+role.name)
		case wide && role.can("Microsoft.Compute/virtualMachines/runCommand/action") && role.can("Microsoft.Storage/storageAccounts/listKeys/action"):
			id.Escalate = append(id.Escalate, "run commands on every server and read every storage key ("+role.name+")")
			s.access(id.ID, node, LevelAdmin, "can take over the subscription through "+role.name)
		}
		for i := range s.Resources {
			r := &s.Resources[i]
			rid := strings.ToLower(r.ID)
			if !wide && !strings.HasPrefix(rid+"/", strings.TrimSuffix(scope, "/")+"/") || r.Kind == ResAccount {
				continue
			}
			switch r.Kind {
			case ResBucket:
				switch {
				case role.canData("Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write"), !wide && role.can("Microsoft.Storage/storageAccounts/listKeys/action"):
					s.access(id.ID, r.ID, LevelWrite, "allowed by "+role.name)
				case role.canData("Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"):
					s.access(id.ID, r.ID, LevelRead, "allowed by "+role.name)
				}
			case ResVault:
				if role.canData("Microsoft.KeyVault/vaults/secrets/getSecret/action") {
					s.access(id.ID, r.ID, LevelRead, "allowed by "+role.name)
				}
			case ResServer:
				if !wide && role.can("Microsoft.Compute/virtualMachines/runCommand/action") {
					s.access(id.ID, r.ID, LevelAdmin, "may run commands on it through "+role.name)
				}
			}
		}
	}))
	for i := range s.Resources {
		r := &s.Resources[i]
		if role := r.Attrs["role"]; role != "" {
			id := c.person(role, "ServicePrincipal", "")
			if id.Name == role {
				id.Name = "Identity of " + r.Name
				id.Kind = IDService
			}
			s.access(r.ID, role, LevelRunsAs, "programs on it use the rights of this identity")
		}
		if r.Kind == ResBucket || r.Kind == ResVault || r.Kind == ResDatabase || r.Critical && r.Kind != ResAccount {
			s.access(node, r.ID, LevelAdmin, "everything in the subscription")
		}
	}
	c.events(ctx)
}

func (c *azureCollector) events(ctx context.Context) {
	s := c.s
	filter := "eventTimestamp ge '" + c.o.since(c.acc).Format(time.RFC3339) + "' and resourceProvider eq 'Microsoft.Authorization'"
	err := c.list(ctx, c.url("/providers/Microsoft.Insights/eventtypes/management/values?$filter="+url.QueryEscape(filter), "2015-04-01"), func(v jv) {
		if !strings.EqualFold(v.s("operationName/value"), "Microsoft.Authorization/roleAssignments/write") || !strings.EqualFold(v.s("status/value"), "Succeeded") && !strings.EqualFold(v.s("status/value"), "Started") {
			return
		}
		body, err := parseJSON([]byte(v.s("properties/requestbody")))
		if err != nil {
			return
		}
		p := body.at("properties")
		if p.isNil() {
			return
		}
		role := c.roles[strings.ToLower(last(p.s("roleDefinitionId")))]
		if !role.can("Microsoft.Authorization/roleAssignments/write") {
			return
		}
		who := p.s("principalId")
		s.Events = append(s.Events, Event{At: v.t("eventTimestamp"), Kind: EvAdminGrant, Identity: who, Name: s.NameOf(who), Actor: v.s("caller"), IP: v.s("httpRequest/clientIpAddress"), Detail: "was given " + role.name})
	})
	s.done("events", "The log of changes", err)
}
