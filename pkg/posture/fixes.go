// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"strings"
)

// fixText holds the steps for each check: first for one provider, then for
// all. NAME, REGION, ID and REF are replaced.
var fixText = map[string][]string{
	"storage-public/aws":        {"Run: aws s3api put-public-access-block --bucket NAME --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true", "If the files are meant for a website, put CloudFront in front of the bucket and keep the bucket closed."},
	"storage-public/gcp":        {"Run: gcloud storage buckets update gs://NAME --public-access-prevention", "If the files are meant for a website, serve them through a load balancer with a backend bucket."},
	"storage-public/azure":      {"Run: az storage account update --ids ID --allow-blob-public-access false", "Give people and programs access with roles instead."},
	"storage-block-off/aws":     {"Run: aws s3control put-public-access-block --account-id REF --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true", "First check that no bucket has to be public, for example an old website."},
	"storage-unencrypted/aws":   {`Run: aws s3api put-bucket-encryption --bucket NAME --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'`},
	"storage-http/aws":          {"Add a statement to the bucket policy that denies every request where aws:SecureTransport is false."},
	"storage-http/azure":        {"Run: az storage account update --ids ID --https-only true --min-tls-version TLS1_2"},
	"storage-no-log/aws":        {"Turn on CloudTrail data events or server access logs for the bucket NAME."},
	"storage-no-log/gcp":        {"In the Google Cloud console open IAM and Admin, Audit Logs, Google Cloud Storage, and turn on Data Read and Data Write."},
	"storage-shared-key/azure":  {"Give programs access with a managed identity.", "Then run: az storage account update --ids ID --allow-shared-key-access false"},
	"network-admin/aws":         {"In the AWS console open EC2, Security Groups, NAME, Inbound rules, and delete the rules for these ports with source 0.0.0.0/0 or ::/0.", "Use Session Manager to work on servers. It needs no open port."},
	"network-admin/gcp":         {"Run: gcloud compute firewall-rules update NAME --source-ranges=35.235.240.0/20", "That range belongs to Identity-Aware Proxy. Then sign in with: gcloud compute ssh SERVER --tunnel-through-iap"},
	"network-admin/azure":       {"In the Azure portal open the network security group NAME, Inbound security rules, and replace the source Any with your own address range.", "Use Azure Bastion to work on servers. It needs no open port."},
	"network-database/aws":      {"In the AWS console open EC2, Security Groups, NAME, Inbound rules, and replace 0.0.0.0/0 with the security group of the servers that use the database."},
	"network-database":          {"Let only the servers that use the database reach this port."},
	"network-all":               {"Delete the rule that opens every port. Open only the ports that people outside have to reach, usually 443."},
	"database-public/aws":       {"Run: aws rds modify-db-instance --db-instance-identifier NAME --no-publicly-accessible --apply-immediately --region REGION", "Let programs reach it from inside the network, and remove 0.0.0.0/0 from its security group."},
	"database-public/gcp":       {"Run: gcloud sql instances patch NAME --clear-authorized-networks", "Connect with the Cloud SQL Auth Proxy or a private address."},
	"database-public/azure":     {"Delete the firewall rule from 0.0.0.0 to 255.255.255.255 on NAME.", "Use a private endpoint, and set public network access to Disabled."},
	"database-public-ip/aws":    {"Run: aws rds modify-db-instance --db-instance-identifier NAME --no-publicly-accessible --region REGION"},
	"database-public-ip":        {"Give the database a private address and turn the public one off."},
	"database-unencrypted/aws":  {"An existing database cannot be switched. Make a copy with encryption: take a snapshot of NAME, copy the snapshot with a KMS key, and restore it.", "Then point your programs at the new database and delete the old one."},
	"database-no-backup/aws":    {"Run: aws rds modify-db-instance --db-instance-identifier NAME --backup-retention-period 7 --apply-immediately --region REGION"},
	"database-no-backup/gcp":    {"Run: gcloud sql instances patch NAME --backup-start-time=02:00"},
	"database-http/gcp":         {"Run: gcloud sql instances patch NAME --ssl-mode=ENCRYPTED_ONLY"},
	"database-http/azure":       {"Set the lowest TLS version of NAME to 1.2."},
	"disk-unencrypted/aws":      {"Turn encryption on for new disks: aws ec2 enable-ebs-encryption-by-default --region REGION", "Replace this disk: take a snapshot, copy it with encryption, and make a new disk from the copy."},
	"copy-public/aws":           {"Stop sharing the copy with everyone. For a disk: aws ec2 modify-snapshot-attribute --snapshot-id ID --attribute createVolumePermission --operation-type remove --group-names all --region REGION", "For a database: aws rds modify-db-snapshot-attribute --db-snapshot-identifier NAME --attribute-name restore --values-to-remove all --region REGION", "Treat the content as known to others: replace every password and key in it."},
	"audit-off/aws":             {"Run: aws cloudtrail create-trail --name company-trail --s3-bucket-name YOUR-LOG-BUCKET --is-multi-region-trail --enable-log-file-validation", "Then run: aws cloudtrail start-logging --name company-trail"},
	"audit-off/azure":           {"In the Azure portal open Monitor, Activity log, Export Activity Logs, and add a setting that sends the category Administrative to a Log Analytics workspace."},
	"audit-unprotected/aws":     {"Run: aws cloudtrail update-trail --name TRAIL --enable-log-file-validation"},
	"network-no-log/aws":        {"In the AWS console open VPC, NAME, Flow logs, and create one that records rejected and accepted traffic."},
	"network-no-log/gcp":        {"Run: gcloud compute networks subnets update NAME --region=REGION --enable-flow-logs"},
	"cluster-open/aws":          {"Run: aws eks update-cluster-config --name NAME --region REGION --resources-vpc-config endpointPublicAccess=true,publicAccessCidrs=YOUR-OFFICE-RANGE,endpointPrivateAccess=true"},
	"cluster-open/gcp":          {"Run: gcloud container clusters update NAME --location=REGION --enable-master-authorized-networks --master-authorized-networks=YOUR-OFFICE-RANGE"},
	"cluster-open/azure":        {"Run: az aks update --ids ID --api-server-authorized-ip-ranges YOUR-OFFICE-RANGE"},
	"cluster-no-log/aws":        {`Run: aws eks update-cluster-config --name NAME --region REGION --logging '{"clusterLogging":[{"types":["api","audit","authenticator"],"enabled":true}]}'`},
	"cluster-secrets/aws":       {"Run: aws eks associate-encryption-config --cluster-name NAME --region REGION with a KMS key of yours for the resource \"secrets\"."},
	"cluster-secrets/gcp":       {"Run: gcloud container clusters update NAME --location=REGION --database-encryption-key=YOUR-KMS-KEY"},
	"cluster-old-sign-in/gcp":   {"Run: gcloud container clusters update NAME --location=REGION --no-enable-legacy-authorization"},
	"cluster-old-sign-in/azure": {"Run: az aks update --ids ID --disable-local-accounts"},
	"root-keys/aws":             {"Sign in as the main user, open Security credentials, and delete its access keys.", "Programs that use them need a role or a user of their own."},
	"root-no-mfa/aws":           {"Sign in as the main user, open Security credentials, and add a security key or passkey. Add a second one as a spare and lock it away."},
	"password-rules/aws":        {"Run: aws iam update-account-password-policy --minimum-password-length 14", "Better: let people sign in through your company directory instead of with AWS passwords."},
	"key-old/aws":               {"Make a new key, put it where the old one is used, check that everything works, then delete the old key.", "Better: use a role, which needs no key. For programs outside AWS use IAM Roles Anywhere or OpenID Connect."},
	"key-old/gcp":               {"Attach the service account to the server or use workload identity, so that no key is needed.", "If you must have a key, make a new one, switch, and delete the old one."},
	"key-old":                   {"Make a new key, switch to it, then delete the old one."},
	"key-unused/aws":            {"Turn the key off first: aws iam update-access-key --user-name USER --access-key-id KEY --status Inactive", "If nothing breaks for two weeks, delete it."},
	"key-unused/gcp":            {"In the Google Cloud console open IAM and Admin, Service Accounts, choose the account, Keys, and turn the key off.", "If nothing breaks for two weeks, delete it."},
	"key-unused":                {"Turn the key off. If nothing breaks for two weeks, delete it."},
	"key-weak":                  {"Make a new key of at least 2048 bits (RSA) or an elliptic curve key, switch to it, and delete this one."},
	"key-no-rotation/aws":       {"Run: aws kms enable-key-rotation --key-id ID --region REGION"},
	"key-no-rotation/azure":     {"In the Azure portal open the key NAME, Rotation policy, and turn automatic rotation on."},
	"key-admin":                 {"Give the program a role with only the rights it needs, then delete this key.", "People should sign in through the company directory with a second step, not with keys."},
	"access-broad":              {"Look at what it used in the last 90 days, and give it only those rights.", "In AWS, IAM Access Analyzer can write that policy from the logs. In Google Cloud and Azure use the recommendations on the IAM page."},
	"access-escalate":           {"Remove these rights, or limit them to named roles and users.", "Where people need them now and then, let them ask for the rights for an hour."},
	"access-unused":             {"Ask the owners if the access is still needed. Turn it off for two weeks, then delete it."},
	"role-open/aws":             {"In the AWS console open IAM, Roles, NAME, Trust relationships, and name the exact account, role or repository that may use it."},
	"role-open/gcp":             {"Remove allUsers and allAuthenticatedUsers from the rights on the service account NAME."},
	"server-metadata/aws":       {"Run: aws ec2 modify-instance-metadata-options --instance-id INSTANCE --http-tokens required --region REGION", "First check that the programs on it use an AWS library from 2020 or later."},
	"server-default-rights/gcp": {"Make a service account with only the rights this server needs, and attach it to the server.", "Take the Editor role away from the default service account."},
	"function-open/aws":         {"If only your own programs call it, set the authentication type of the function address to AWS_IAM.", "If it has to be open, check that the code tests who is calling."},
	"vault-open/azure":          {"Run: az keyvault update --ids ID --default-action Deny", "Then add the networks that need it."},
	"vault-delete/azure":        {"Run: az keyvault update --ids ID --enable-purge-protection true"},
	"secret-old":                {"Change the password at the place it opens, store the new one, and turn automatic rotation on."},

	"mfa-missing/entra":             {"In the Microsoft Entra admin center open Protection, Conditional Access, and add a policy that asks all users for a second step.", "Without a premium licence, turn on Security defaults under Properties."},
	"mfa-missing/google_workspace":  {"In the Google Admin console open Security, 2-Step Verification, and set Enforcement to On."},
	"mfa-missing/okta":              {"In the Okta admin console open Security, Authentication Policies, and ask for two factors in the policy of each app."},
	"mfa-missing/github":            {"Open the organization's Settings, Authentication security, and turn on Require two-factor authentication. Members without it lose access until they set it up."},
	"mfa-missing/aws":               {"Let people sign in through IAM Identity Center with your company directory.", "Until then, each person can add a passkey under IAM, Users, Security credentials."},
	"mfa-missing-admin":             {"Give this person two security keys or passkeys today, and make the second step a must for all administrators."},
	"mfa-weak":                      {"Move people to passkeys or security keys, starting with those who handle money or customer data."},
	"mfa-weak-admin/entra":          {"Add a conditional access policy for administrator roles with the authentication strength Phishing-resistant MFA."},
	"mfa-weak-admin":                {"Give this person two security keys or passkeys, and allow administrators to use only those."},
	"mfa-optional/entra":            {"Turn on Security defaults, or add a conditional access policy that asks all users for a second step in all apps."},
	"mfa-optional/google_workspace": {"In the Google Admin console open Security, 2-Step Verification, and set Enforcement to On."},
	"mfa-optional/github":           {"Open the organization's Settings, Authentication security, and turn on Require two-factor authentication."},
	"old-sign-in/entra":             {"Add a conditional access policy that blocks Exchange ActiveSync clients and Other clients for all users."},
	"admin-dormant":                 {"Ask the person if they still need the rights. If there is no answer in a week, take the rights away."},
	"admin-standing/entra":          {"Use Privileged Identity Management: make people eligible, so that they switch the role on for a few hours when they need it.", "Keep two emergency accounts with security keys that are always on."},
	"admin-many":                    {"Keep two to four people with full control. Give the others a smaller role."},
	"guest-admin":                   {"Take the administrator rights away. If the person has to do this work, give them an account of your own company, with a second step and an end date."},
	"key-long-lived":                {"Use a certificate, a managed identity or a federated sign-in instead of a secret.", "If you must have a secret, let it end after 6 months or less."},
	"key-no-end":                    {"Replace it with a token that has an end date."},
	"agent-shared":                  {"Give the agent an account of its own with only the rights it needs.", "Then take the person's password, keys and tokens out of the agent's settings, and replace them."},
	"left-company":                  {"Delete the keys and take away the roles, then close the account.", "Add this place to your list for people who leave."},
	"base-write/github":             {"Open the organization's Settings, Member privileges, and set Base permissions to Read or No permission."},

	"db-superuser":     {"Make a database user with only the rights the program needs, and use the full-rights user only for upgrades."},
	"db-everyone":      {"Run: REVOKE ALL ON NAME FROM PUBLIC;", "Then give rights to the users that need the table."},
	"db-no-encryption": {"PostgreSQL: set ssl = on, and use hostssl instead of host in pg_hba.conf. MySQL: set require_secure_transport = ON."},

	"signal-travel":  {"Call the person. If they did not sign in from both places: end all their sessions, change the password, and look at what was done from the unknown address."},
	"signal-fatigue": {"Call the person. If they did not ask for the prompts: change the password, because somebody has it.", "Turn on number matching, or move to passkeys."},
	"signal-session": {"End all sessions of this person, then check their computer for malware that steals browser data."},
	"signal-admin":   {"Ask the person who made the change. If they do not know about it, take the rights away at once and treat it as an attack."},
	"signal-agent":   {"Replace the agent's key or token.", "If the new place is right, add it to the places this agent works from."},
}

// fixSteps returns the steps to fix a check on one thing.
func fixSteps(s *Snapshot, name, on string) []string {
	t := fixText[name+"/"+string(s.Provider)]
	if t == nil {
		t = fixText[name]
	}
	if t == nil && name == "storage-public-write" {
		t = fixText["storage-public/"+string(s.Provider)]
	}
	label, region, short := s.NameOf(on), "", last(on)
	if r := s.resource(on); r != nil && r.Attrs["policy"] != "" {
		return policySteps(name, r)
	}
	if r := s.resource(on); r != nil {
		region = r.Region
		label = r.Name
		if g := r.Attrs["group"]; g != "" {
			short = g
		}
		if v := r.Attrs["instance"]; v != "" {
			short = v
		}
	}
	id := on
	if s.Provider == AWS {
		id = short
	}
	rep := strings.NewReplacer("NAME", label, "INSTANCE", short, "REGION", region, "ID", id, "REF", s.Ref)
	out := make([]string, len(t))
	for i, l := range t {
		if strings.HasPrefix(l, "Run: ") || strings.Contains(l, ": aws ") || strings.Contains(l, ": gcloud ") || strings.Contains(l, ": az ") || strings.Contains(l, "NAME") {
			l = replaceWords(l, rep)
		}
		out[i] = l
	}
	return out
}

// policySteps are the steps for a rule of a Google firewall policy, which has
// commands of its own.
func policySteps(check string, r *Resource) []string {
	cmd := "gcloud compute network-firewall-policies rules update " + r.Attrs["rule"] + " --firewall-policy=" + r.Attrs["policy"] + " --global-firewall-policy"
	var out []string
	switch r.Attrs["policy_type"] {
	case "NETWORK":
	case "NETWORK_REGIONAL":
		cmd = strings.TrimSuffix(cmd, "--global-firewall-policy") + "--firewall-policy-region=" + r.Region
	case "HIERARCHY":
		cmd = "gcloud compute firewall-policies rules update " + r.Attrs["rule"] + " --firewall-policy=" + r.Attrs["policy"]
		out = append(out, "This rule belongs to your organization or a folder and also decides about other projects. Talk to the people who look after it first.")
	default:
		return []string{"Google itself made this rule for a service that you use. Look the service up in the Google Cloud console under VPC network, Firewall policies, and close the port there."}
	}
	if check == "network-admin" {
		return append(out, "Run: "+cmd+" --src-ip-ranges=35.235.240.0/20", "That range belongs to Identity-Aware Proxy. Then sign in with: gcloud compute ssh SERVER --tunnel-through-iap")
	}
	return append(out, "Run: "+cmd+" --disabled", "Give programs that used this way in a rule of their own with their address range as the source.")
}

// replaceWords replaces the placeholders, but not inside longer words such as
// AWS_IAM or VALID.
func replaceWords(l string, rep *strings.Replacer) string {
	var b strings.Builder
	word := func(c byte) bool {
		return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '_' || c >= '0' && c <= '9'
	}
	for i := 0; i < len(l); {
		j := i
		for j < len(l) && word(l[j]) {
			j++
		}
		if j == i {
			b.WriteByte(l[i])
			i++
			continue
		}
		switch w := l[i:j]; w {
		case "NAME", "INSTANCE", "REGION", "ID", "REF":
			b.WriteString(rep.Replace(w))
		default:
			b.WriteString(w)
		}
		i = j
	}
	return b.String()
}
