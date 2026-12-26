// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// These tests hold what the vendors document and a quick look at an account
// gets wrong.

func snapshotOf(t *testing.T, b *bench, r *Result) *Snapshot {
	t.Helper()
	sn, err := b.Store.Snapshot(context.Background(), r.Account.ID)
	if err != nil {
		t.Fatal(err)
	}
	return sn
}

func TestREQ_EID005_GoogleRuleThatDeniesWins(t *testing.T) {
	v, secret := gcpLab(t)
	rule := func(name, net string, prio int, kind string, ports list, more obj) obj {
		o := obj{"name": name, "direction": "INGRESS", "network": "global/networks/" + net, "priority": prio, "sourceRanges": list{"0.0.0.0/0"}, kind: list{obj{"IPProtocol": "tcp", "ports": ports}}}
		for k, x := range more {
			o[k] = x
		}
		return o
	}
	v.Routes["/compute/v1/projects/"+labProject+"/global/firewalls"] = obj{"items": list{
		rule("allow-ssh", "default", 1000, "allowed", list{"22"}, nil),
		rule("deny-ssh", "default", 900, "denied", list{"20-25"}, nil),
		rule("allow-rdp", "default", 1000, "allowed", list{"3389"}, nil),
		rule("deny-rdp-later", "default", 2000, "denied", list{"3389"}, nil),
		rule("allow-vnc", "default", 1000, "allowed", list{"5900"}, nil),
		rule("deny-vnc-for-some", "default", 900, "denied", list{"5900"}, obj{"targetTags": list{"office"}}),
		rule("allow-postgres", "default", 1000, "allowed", list{"5432"}, nil),
		rule("deny-postgres-elsewhere", "other", 900, "denied", list{"5432"}, nil),
		rule("allow-mysql", "default", 1000, "allowed", list{"3306"}, nil),
		rule("deny-mysql-same-number", "default", 1000, "denied", list{"3306"}, nil),
	}}
	b := newBench(t, labOptions())
	r := connectAndCheck(t, b, gcpAccount(v.URL), secret)
	wantIssues(t, r.Issues, [][2]string{{"network-admin", "allow-rdp"}, {"network-admin", "allow-vnc"}, {"network-database", "allow-postgres"}})
	wantNone(t, r.Issues, "network-admin", "allow-ssh")
	wantNone(t, r.Issues, "network-database", "allow-mysql")
}

func TestREQ_EID005_AgeOfAGoogleSecretIsTheOneOfItsValue(t *testing.T) {
	v, secret := gcpLab(t)
	p := "/v1/projects/" + labProject + "/secrets"
	v.Routes[p] = obj{"secrets": list{obj{"name": "projects/4242/secrets/changed-often", "createTime": "2020-01-01T00:00:00Z"}, obj{"name": "projects/4242/secrets/forgotten", "createTime": "2020-01-01T00:00:00Z"}}}
	v.Routes[p+"/changed-often/versions/latest"] = obj{"name": "x/versions/40", "createTime": ago(20 * day), "state": "ENABLED"}
	v.Routes[p+"/forgotten/versions/latest"] = obj{"name": "x/versions/1", "createTime": "2020-01-01T00:00:00Z", "state": "ENABLED"}
	v.Routes[p+"/changed-often:getIamPolicy"], v.Routes[p+"/forgotten:getIamPolicy"] = obj{}, obj{}
	b := newBench(t, labOptions())
	r := connectAndCheck(t, b, gcpAccount(v.URL), secret)
	wantIssues(t, r.Issues, [][2]string{{"secret-old", "forgotten"}})
	wantNone(t, r.Issues, "secret-old", "changed-often")
}

func TestREQ_EID014_AccountsOfGoogleItselfAreNoSuppliers(t *testing.T) {
	for mail, own := range map[string]bool{
		"service-4242@compute-system.iam.gserviceaccount.com":           true,
		"service-4242@gcp-sa-cloudbuild.iam.gserviceaccount.com":        true,
		"service-4242@container-engine-robot.iam.gserviceaccount.com":   true,
		"project-4242@storage-transfer-service.iam.gserviceaccount.com": true,
		"4242@cloudservices.gserviceaccount.com":                        true,
		"4242@cloudbuild.gserviceaccount.com":                           false, // runs the customer's own builds
		"service-4242@partner-tool.iam.gserviceaccount.com":             false, // anybody can choose this name
		"compute-system@partner-tool.iam.gserviceaccount.com":           false,
		"4242-compute@developer.gserviceaccount.com":                    false,
	} {
		if googleOwn(mail) != own {
			t.Errorf("%s: %v", mail, !own)
		}
	}
	v, secret := gcpLab(t)
	pol := v.Routes["POST /v1/projects/"+labProject+":getIamPolicy"].(obj)
	pol["bindings"] = append(pol["bindings"].(list), obj{"role": "roles/editor", "members": list{"serviceAccount:4242@cloudservices.gserviceaccount.com"}},
		obj{"role": "roles/compute.serviceAgent", "members": list{"serviceAccount:service-4242@compute-system.iam.gserviceaccount.com"}},
		obj{"role": "roles/storage.objectAdmin", "members": list{"serviceAccount:service-4242@partner-tool.iam.gserviceaccount.com"}})
	org := v.Routes["POST /v1/organizations/77:getIamPolicy"].(obj)
	org["bindings"] = append(org["bindings"].(list), obj{"role": "roles/browser", "members": list{"serviceAccount:service-4242@partner-tool.iam.gserviceaccount.com"}})
	b := newBench(t, labOptions())
	r := connectAndCheck(t, b, gcpAccount(v.URL), secret)
	wantNone(t, r.Issues, "access-escalate", "cloudservices")
	found := false
	for _, g := range snapshotOf(t, b, r).Grants {
		if strings.Contains(g.App, "compute-system") || strings.Contains(g.App, "cloudservices") {
			t.Errorf("a supplier that is Google itself: %s", g.App)
		}
		if strings.Contains(g.App, "service-4242@partner-tool") {
			found = strings.Contains(g.Revoke, "gcloud projects remove-iam-policy-binding "+labProject+" --member=serviceAccount:"+g.App+" --role=roles/storage.objectAdmin --all") &&
				strings.Contains(g.Revoke, "gcloud organizations remove-iam-policy-binding 77 --member=serviceAccount:"+g.App+" --role=roles/browser --all")
		}
	}
	if !found {
		t.Error("a supplier with a name like Google's is missing, or the command to take its role away is not complete")
	}
}

func TestREQ_EID005_AzureOpensOnlyWhatARuleOpens(t *testing.T) {
	v := azureLab(t)
	sub := "/subscriptions/" + labSubscription
	rg := sub + "/resourceGroups/shop/providers/"
	vms := v.Routes[sub+"/providers/Microsoft.Compute/virtualMachines"].(obj)
	for _, n := range []string{"2", "3"} {
		vms["value"] = append(vms["value"].(list), obj{"id": rg + "Microsoft.Compute/virtualMachines/vm" + n, "name": "vm" + n, "location": "westeurope", "properties": obj{"networkProfile": obj{"networkInterfaces": list{obj{"id": rg + "Microsoft.Network/networkInterfaces/nic" + n}}}}})
	}
	b := newBench(t, labOptions())
	sn := snapshotOf(t, b, connectAndCheck(t, b, azureAccount(v.URL), "app-secret"))
	for id, open := range map[string]bool{"vm2": false, "vm3": true} {
		r := sn.resource(rg + "Microsoft.Compute/virtualMachines/" + id)
		if r == nil || len(r.Ports) > 0 != open {
			t.Errorf("%s: %+v", id, r)
		}
	}
	for r, want := range map[[2]string]bool{{"0.0.0.0", "255.255.255.255"}: true, {"1.0.0.0", "223.255.255.255"}: true, {"0.0.0.0", "0.0.0.0"}: false, {"203.0.113.1", "203.0.113.9"}: false} {
		if azureWide(r[0], r[1]) != want {
			t.Errorf("%v: %v", r, !want)
		}
	}
}

func TestREQ_EID005_AzureKeysAreReadOneByOne(t *testing.T) {
	v := azureLab(t)
	b := newBench(t, labOptions())
	r := connectAndCheck(t, b, azureAccount(v.URL), "app-secret")
	wantIssues(t, r.Issues, [][2]string{{"key-no-rotation", "orders"}, {"key-weak", "orders"}})
	wantNone(t, r.Issues, "key-no-rotation", "invoices") // Azure replaces it every 90 days
	wantNone(t, r.Issues, "key-weak", "invoices")
}

func TestREQ_EID005_AzureContainerOfAnOldAccountIsPublic(t *testing.T) {
	v := azureLab(t)
	accts := v.Routes["/subscriptions/"+labSubscription+"/providers/Microsoft.Storage/storageAccounts"].(obj)["value"].(list)
	delete(accts[0].(obj)["properties"].(obj), "allowBlobPublicAccess")
	b := newBench(t, labOptions())
	wantIssues(t, connectAndCheck(t, b, azureAccount(v.URL), "app-secret").Issues, [][2]string{{"storage-public", "labfiles/images"}})
}

// A role on the resource group "shop" says nothing about "shop-archive".
func TestREQ_EID001_AzureRoleStopsAtItsGroup(t *testing.T) {
	v := azureLab(t)
	sub := "/subscriptions/" + labSubscription
	id := sub + "/resourceGroups/shop-archive/providers/Microsoft.Storage/storageAccounts/labarchive"
	accts := v.Routes[sub+"/providers/Microsoft.Storage/storageAccounts"].(obj)
	accts["value"] = append(accts["value"].(list), obj{"id": id, "name": "labarchive", "properties": obj{"allowBlobPublicAccess": false}})
	v.Routes[id+"/blobServices/default/containers"] = obj{"value": list{}}
	as := v.Routes[sub+"/providers/Microsoft.Authorization/roleAssignments"].(obj)
	as["value"] = append(as["value"].(list), obj{"properties": obj{"roleDefinitionId": sub + "/providers/Microsoft.Authorization/roleDefinitions/blob", "principalId": "u-peter", "principalType": "User", "scope": sub + "/resourceGroups/shop"}})
	b := newBench(t, labOptions())
	sn := snapshotOf(t, b, connectAndCheck(t, b, azureAccount(v.URL), "app-secret"))
	inside := false
	for _, e := range sn.Access {
		if e.From != "u-peter" {
			continue
		}
		if strings.Contains(e.To, "shop-archive") {
			t.Errorf("the role reaches another group: %+v", e)
		}
		inside = inside || strings.HasSuffix(e.To, "/labsafe")
	}
	if !inside {
		t.Error("the role does not reach its own group")
	}
}

// Policies of the organization and of the network decide together with the
// firewall rules: they open ports that no rule names, and close others.
func TestREQ_EID005_GoogleFirewallPoliciesCount(t *testing.T) {
	v, secret := gcpLab(t)
	root := "/compute/v1/projects/" + labProject
	rule := func(prio int, action, port string, match obj, more obj) obj {
		m := obj{"srcIpRanges": list{"0.0.0.0/0"}, "layer4Configs": list{obj{"ipProtocol": "tcp", "ports": list{port}}}}
		for k, x := range match {
			m[k] = x
		}
		o := obj{"priority": prio, "action": action, "direction": "INGRESS", "match": m}
		for k, x := range more {
			o[k] = x
		}
		return o
	}
	all := func(prio int, action string) obj {
		return rule(prio, action, "", obj{"layer4Configs": list{obj{"ipProtocol": "all"}}}, nil)
	}
	classic := func(name, port string) obj {
		return obj{"name": name, "direction": "INGRESS", "network": "global/networks/default", "sourceRanges": list{"0.0.0.0/0"}, "allowed": list{obj{"IPProtocol": "tcp", "ports": list{port}}}}
	}
	v.Routes[root+"/global/firewalls"] = obj{"items": list{classic("allow-ssh", "22"), classic("allow-rdp", "3389"), classic("allow-range", "5900-5985")}}
	v.Routes[root+"/zones/europe-west3-a/instances/shop-1/getEffectiveFirewalls"] = obj{"firewallPolicys": list{
		obj{"type": "HIERARCHY", "name": "99001", "shortName": "company", "rules": list{
			rule(100, "deny", "22", nil, nil),   // closes allow-ssh
			rule(200, "deny", "5900", nil, nil), // closes a part of allow-range
			rule(300, "allow", "23", nil, nil),  // open, whatever the network says
			rule(400, "deny", "3389", obj{"srcIpRanges": list{}, "srcRegionCodes": list{"XX"}}, nil), // for one country only
			all(2147483645, "goto_next")}},
		obj{"type": "NETWORK", "name": "shop-policy", "shortName": "shop-policy", "rules": list{
			rule(1000, "allow", "5432", nil, nil),
			rule(1001, "allow", "3306", obj{"srcNetworkType": "INTRA_VPC"}, nil),            // not from the internet
			rule(1002, "allow", "1433", obj{"destIpRanges": list{"10.9.0.0/16"}}, nil),      // another server
			rule(1003, "allow", "27017", nil, obj{"disabled": true}),                        // turned off
			rule(1004, "goto_next", "6379", nil, nil),                                       // the policy of the region decides
			rule(1005, "allow", "6379", nil, nil),                                           // comes too late
			rule(1006, "allow", "9200", obj{"srcIpRanges": list{"198.51.100.0/24"}}, nil)}}, // for one network only
		obj{"type": "NETWORK_REGIONAL", "name": "berlin", "shortName": "berlin", "rules": list{rule(10, "allow", "1521", nil, nil), rule(11, "deny", "0-65535", nil, nil)}}}}
	b := newBench(t, labOptions())
	r := connectAndCheck(t, b, gcpAccount(v.URL), secret)
	wantIssues(t, r.Issues, [][2]string{{"network-admin", "allow-rdp"}, {"network-admin", "company, rule 300"}, {"network-admin", "allow-range"},
		{"network-database", "shop-policy, rule 1000"}, {"network-database", "berlin, rule 10"}})
	wantNone(t, r.Issues, "network-admin", "allow-ssh")
	for _, n := range []string{"1001", "1002", "1003", "1005", "1006"} {
		wantNone(t, r.Issues, "network-database", "shop-policy, rule "+n)
	}
	seen := func(check, name string) string {
		x := has(r.Issues, check, name)
		if x == nil {
			return ""
		}
		return strings.Join(x.Facts, "\n") + "\n" + strings.Join(x.Fix, "\n")
	}
	if s := seen("network-admin", "allow-range"); strings.Contains(s, "port 5900") || !strings.Contains(s, "port 5985") || !strings.Contains(s, "used by shop-1") {
		t.Errorf("what is left of a range that a policy closes in part: %s", s)
	}
	for n, want := range map[string]string{
		"company, rule 300": "gcloud compute firewall-policies rules update 300 --firewall-policy=99001 --src-ip-ranges=35.235.240.0/20",
	} {
		if s := seen("network-admin", n); !strings.Contains(s, want) {
			t.Errorf("%s: %s", n, s)
		}
	}
	for n, want := range map[string]string{
		"shop-policy, rule 1000": "rules update 1000 --firewall-policy=shop-policy --global-firewall-policy --disabled",
		"berlin, rule 10":        "rules update 10 --firewall-policy=berlin --firewall-policy-region=europe-west3 --disabled",
	} {
		if s := seen("network-database", n); !strings.Contains(s, want) {
			t.Errorf("%s: %s", n, s)
		}
	}
	sn, err := b.Store.Snapshot(context.Background(), r.Account.ID)
	if err != nil {
		t.Fatal(err)
	}
	for i := range sn.Resources {
		if x := &sn.Resources[i]; x.Kind == ResServer && x.Name == "shop-1" && (len(portsIn(x.Ports, adminPorts)) == 0 || slices.ContainsFunc(x.Ports, func(p Port) bool { return p.From <= 22 && p.To >= 22 })) {
			t.Errorf("the server shows the ports %+v", x.Ports)
		}
	}

	var tried []string
	for _, n := range []string{"allow-range", "company, rule 300"} {
		for _, p := range ProbesFor(sn, r.Account, *has(r.Issues, "network-admin", n)) {
			tried = append(tried, p.Address)
		}
	}
	if strings.Join(tried, " ") != "203.0.114.80:5985 203.0.114.80:23" {
		t.Errorf("tried from outside: %v", tried)
	}

	// A network may ask its policies before its rules.
	v.Mu.Lock()
	v.Routes[root+"/global/networks"] = obj{"items": list{obj{"name": "default", "networkFirewallPolicyEnforcementOrder": "BEFORE_CLASSIC_FIREWALL"}}}
	v.Mu.Unlock()
	r2, err := b.Check(context.Background(), r.Account.ID)
	if err != nil {
		t.Fatal(err)
	}
	wantNone(t, r2.Issues, "network-admin", "allow-rdp")

	// Without the right to read policies, the rules count and the gap is named.
	v.Mu.Lock()
	delete(v.Routes, root+"/zones/europe-west3-a/instances/shop-1/getEffectiveFirewalls")
	v.Mu.Unlock()
	if r2, err = b.Check(context.Background(), r.Account.ID); err != nil {
		t.Fatal(err)
	}
	wantIssues(t, r2.Issues, [][2]string{{"network-admin", "allow-ssh"}, {"network-admin", "allow-rdp"}})
	if !slices.ContainsFunc(r2.Gaps, func(g Gap) bool { return g.What == "Firewall policies" }) {
		t.Errorf("nothing says that the policies were not read: %+v", r2.Gaps)
	}
}
