// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Setup says how to give Kestiro read-only access to one kind of account,
// ready to copy.
type Setup struct {
	Provider Provider `json:"provider"`
	Label    string   `json:"label"`
	Summary  string   `json:"summary"`
	// Reads lists in plain words what Kestiro reads.
	Reads []string `json:"reads"`
	// Permissions are the exact rights the setup gives.
	Permissions []string     `json:"permissions"`
	Steps       []SetupStep  `json:"steps"`
	Fields      []SetupField `json:"fields"`
	// Secret describes the one secret that is needed, if any.
	Secret *SetupField `json:"secret,omitempty"`
	// Prove says how the same access proves that the account is yours.
	Prove string `json:"prove,omitempty"`
	// Limits lists what the vendor does not give on every plan.
	Limits []string `json:"limits"`
	// ExternalID is the AWS external ID that the texts use.
	ExternalID string `json:"external_id,omitempty"`
}

// NewExternalID makes an external ID for an AWS role. With it, nobody can have
// another customer's Kestiro use the role.
func NewExternalID() string { return "kst-" + strings.ToLower(rand.Text()) }

// SetupStep is one step with texts to copy.
type SetupStep struct {
	Text  string     `json:"text"`
	Copy  []CopyText `json:"copy"`
	Where string     `json:"where,omitempty"`
}

// CopyText is one text to copy, with the name of the tool it is for.
type CopyText struct {
	Label string `json:"label"`
	Text  string `json:"text"`
}

// SetupField is one value to fill in.
type SetupField struct {
	Name     string `json:"name"`
	Label    string `json:"label"`
	Help     string `json:"help"`
	Example  string `json:"example"`
	Required bool   `json:"required"`
}

// SetupInput fills the texts in.
type SetupInput struct {
	Provider   Provider
	Ref        string // account number, project, subscription, directory, domain, organization
	ExternalID string // AWS
	Token      string // the ownership token of the registered asset, when there is one
	Samples    bool   // also read samples of stored data
	Engine     string // postgres or mysql
}

// awsPermissions are the rights that the reads in aws_auth.go need. A test
// compares the two lists.
var awsPermissions = []string{
	"cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus", "cloudtrail:LookupEvents",
	"ec2:DescribeFlowLogs", "ec2:DescribeInstances", "ec2:DescribeRegions", "ec2:DescribeSecurityGroups", "ec2:DescribeSnapshots", "ec2:DescribeVolumes", "ec2:DescribeVpcs", "ec2:GetEbsEncryptionByDefault",
	"eks:DescribeCluster", "eks:ListClusters",
	"elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeTargetGroups", "elasticloadbalancing:DescribeTargetHealth",
	"iam:GenerateCredentialReport", "iam:GetAccountAuthorizationDetails", "iam:GetAccountPasswordPolicy", "iam:GetAccountSummary", "iam:GetCredentialReport", "iam:ListAccessKeys", "iam:ListVirtualMFADevices", "iam:SimulatePrincipalPolicy",
	"kms:DescribeKey", "kms:GetKeyRotationStatus", "kms:ListKeys",
	"lambda:GetFunctionUrlConfig", "lambda:ListFunctionUrlConfigs", "lambda:ListFunctions",
	"rds:DescribeDBInstances", "rds:DescribeDBSnapshotAttributes", "rds:DescribeDBSnapshots",
	"s3:GetAccountPublicAccessBlock", "s3:GetBucketAcl", "s3:GetBucketLocation", "s3:GetBucketLogging", "s3:GetBucketPolicy", "s3:GetBucketPolicyStatus", "s3:GetBucketPublicAccessBlock", "s3:GetBucketTagging", "s3:GetBucketVersioning", "s3:GetEncryptionConfiguration", "s3:ListAllMyBuckets",
	"secretsmanager:ListSecrets",
}

var awsSamplePermissions = []string{"s3:GetObject", "s3:ListBucket"}

var gcpPermissions = []string{
	"cloudsql.backupRuns.list", "cloudsql.instances.list", "compute.firewalls.list", "compute.instances.get", "compute.instances.getEffectiveFirewalls", "compute.instances.list", "compute.networks.list", "compute.projects.get", "compute.subnetworks.list", "container.clusters.list",
	"iam.roles.get", "iam.serviceAccountKeys.list", "iam.serviceAccounts.getIamPolicy", "iam.serviceAccounts.list", "logging.logEntries.list",
	"policyanalyzer.serviceAccountKeyLastAuthenticationActivities.query", "policyanalyzer.serviceAccountLastAuthenticationActivities.query",
	"resourcemanager.projects.get", "resourcemanager.projects.getIamPolicy", "secretmanager.secrets.getIamPolicy", "secretmanager.secrets.list", "secretmanager.versions.get",
	"serviceusage.services.use", "storage.buckets.getIamPolicy", "storage.buckets.list",
}

var gcpSamplePermissions = []string{"storage.objects.get", "storage.objects.list"}

var azurePermissions = []string{
	"Microsoft.Authorization/roleAssignments/read", "Microsoft.Authorization/roleDefinitions/read",
	"Microsoft.Compute/disks/read", "Microsoft.Compute/virtualMachines/read", "Microsoft.ContainerService/managedClusters/read",
	"Microsoft.DBforMySQL/flexibleServers/backups/read", "Microsoft.DBforMySQL/flexibleServers/firewallRules/read", "Microsoft.DBforMySQL/flexibleServers/read",
	"Microsoft.DBforPostgreSQL/flexibleServers/backups/read", "Microsoft.DBforPostgreSQL/flexibleServers/firewallRules/read", "Microsoft.DBforPostgreSQL/flexibleServers/read",
	"Microsoft.Insights/diagnosticSettings/read", "Microsoft.Insights/eventtypes/values/read",
	"Microsoft.KeyVault/vaults/keys/read", "Microsoft.KeyVault/vaults/read",
	"Microsoft.Network/networkInterfaces/read", "Microsoft.Network/networkSecurityGroups/read", "Microsoft.Network/publicIPAddresses/read", "Microsoft.Network/virtualNetworks/read",
	"Microsoft.Resources/subscriptions/read", "Microsoft.Sql/servers/firewallRules/read", "Microsoft.Sql/servers/read",
	"Microsoft.Storage/storageAccounts/blobServices/containers/read", "Microsoft.Storage/storageAccounts/read",
}

var azureSamplePermissions = []string{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"}

// graphPermissions are Microsoft Graph application permissions.
var graphPermissions = []string{"Application.Read.All", "AuditLog.Read.All", "DelegatedPermissionGrant.Read.All", "GroupMember.Read.All", "Organization.Read.All", "Policy.Read.All", "RoleManagement.Read.Directory", "User.Read.All"}

func lines(l []string, before, after string) string {
	var b strings.Builder
	for i, s := range l {
		b.WriteString(before + s)
		if i < len(l)-1 {
			b.WriteString(after)
		}
	}
	return b.String()
}

func quoted(l []string) []string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = `"` + s + `"`
	}
	return out
}

// awsPolicy is the smallest policy that lets every check work.
func awsPolicy(samples bool) string {
	type stmt struct {
		Sid      string   `json:"Sid"`
		Effect   string   `json:"Effect"`
		Action   []string `json:"Action"`
		Resource string   `json:"Resource"`
	}
	st := []stmt{{"KestiroReadsSettings", "Allow", awsPermissions, "*"}}
	if samples {
		st = append(st, stmt{"KestiroReadsSamples", "Allow", awsSamplePermissions, "*"})
	}
	b, _ := json.MarshalIndent(map[string]any{"Version": "2012-10-17", "Statement": st}, "", "  ")
	return string(b)
}

var pasteable = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+=,-]{0,199}$`)

// SetupFor writes the setup for one kind of account.
func SetupFor(in SetupInput) Setup {
	// These values end up in commands that people paste into a terminal.
	if !pasteable.MatchString(in.Ref) {
		in.Ref = ""
	}
	if !pasteable.MatchString(in.ExternalID) {
		in.ExternalID = ""
	}
	s := Setup{Provider: in.Provider, Label: in.Provider.Label(), Limits: []string{}}
	ref := SetupField{Name: "account", Label: in.Provider.RefName(), Required: true}
	mark := orElse(in.Token, "TOKEN")
	proof := func(how string) string {
		return "To prove that the account is yours, " + how + ", and add the account under Assets if it is not there yet. Tests stay blocked until then, and stop again when the mark is removed."
	}
	switch in.Provider {
	case AWS:
		ext := orElse(in.ExternalID, "EXTERNAL_ID")
		s.ExternalID = in.ExternalID
		acct := orElse(in.Ref, "ACCOUNT_NUMBER")
		s.Summary = "A read-only role in your AWS account. Kestiro signs in with your own AWS profile, or with an access key that may do nothing but use this role."
		s.Reads = []string{"Settings of storage, networks, servers, databases, clusters, functions and keys", "Users, roles, access keys and their rights", "The record of changes of the last days"}
		s.Permissions = slices.Clone(awsPermissions)
		if in.Samples {
			s.Permissions = append(s.Permissions, awsSamplePermissions...)
		}
		trust := fmt.Sprintf(`{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"AWS": "arn:aws:iam::%s:root"},
    "Action": "sts:AssumeRole",
    "Condition": {"StringEquals": {"sts:ExternalId": "%s"}}
  }]
}`, acct, ext)
		tag := ""
		tfTag := ""
		if in.Token != "" {
			tag = " \\\n  --tags Key=" + MarkName + ",Value=" + in.Token
			tfTag = "\n  tags = {\n    \"" + MarkName + "\" = \"" + in.Token + "\"\n  }"
		}
		tfActions := lines(quoted(awsPermissions), "      ", ",\n")
		tfSample := ""
		if in.Samples {
			tfSample = "\n  statement {\n    sid       = \"KestiroReadsSamples\"\n    actions   = [" + strings.Join(quoted(awsSamplePermissions), ", ") + "]\n    resources = [\"*\"]\n  }"
		}
		s.Steps = []SetupStep{
			{Text: "Make the role. Use the AWS command line or Terraform.", Copy: []CopyText{
				{"AWS command line", "cat > kestiro-trust.json <<'EOF'\n" + trust + "\nEOF\ncat > kestiro-policy.json <<'EOF'\n" + awsPolicy(in.Samples) + "\nEOF\naws iam create-role --role-name kestiro-read-only \\\n  --assume-role-policy-document file://kestiro-trust.json" + tag + "\naws iam put-role-policy --role-name kestiro-read-only \\\n  --policy-name kestiro-read-only --policy-document file://kestiro-policy.json"},
				{"Terraform", fmt.Sprintf(`data "aws_iam_policy_document" "kestiro_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::%s:root"]
    }
    condition {
      test     = "StringEquals"
      variable = "sts:ExternalId"
      values   = ["%s"]
    }
  }
}

data "aws_iam_policy_document" "kestiro_read" {
  statement {
    sid = "KestiroReadsSettings"
    actions = [
%s
    ]
    resources = ["*"]
  }%s
}

resource "aws_iam_role" "kestiro" {
  name               = "kestiro-read-only"
  assume_role_policy = data.aws_iam_policy_document.kestiro_trust.json%s
}

resource "aws_iam_role_policy" "kestiro" {
  name   = "kestiro-read-only"
  role   = aws_iam_role.kestiro.id
  policy = data.aws_iam_policy_document.kestiro_read.json
}`, acct, ext, tfActions, tfSample, tfTag)},
				{"Policy only", awsPolicy(in.Samples)},
			}},
			{Text: "Connect the account. The profile is the one you use with the AWS command line. It needs the right sts:AssumeRole on the role.", Copy: []CopyText{
				{"Kestiro", "kestiro accounts connect aws --role arn:aws:iam::" + acct + ":role/kestiro-read-only --external-id " + ext + " --profile default"}}},
		}
		ref.Required, ref.Help, ref.Example = false, "12 digits. Kestiro asks AWS when you leave it empty.", "123456789012"
		s.Fields = []SetupField{ref,
			{Name: "role_arn", Label: "Role", Help: "The role you made. Leave it empty to use the sign-in directly.", Example: "arn:aws:iam::123456789012:role/kestiro-read-only"},
			{Name: "external_id", Label: "External ID", Help: "Must be the same as in the role.", Example: ext},
			{Name: "profile", Label: "AWS profile", Help: "A profile from the AWS command line on this computer.", Example: "default"},
			{Name: "regions", Label: "Regions", Help: "Leave it empty to check every region that is turned on.", Example: "eu-central-1, us-east-1"}}
		s.Secret = &SetupField{Name: "secret", Label: "Access key", Help: "Only when you use no profile: the key ID and the secret key with a | between them.", Example: "KEY_ID|SECRET_KEY"}
		s.Prove = proof("put the tag " + MarkName + " with the value " + mark + " on the role")
		s.Limits = []string{"AWS gives no location for sign-ins, so sign-ins from two distant places are found in your identity provider instead.", "AWS keeps changes for 90 days."}
	case GCP:
		p := orElse(in.Ref, "PROJECT_ID")
		perms := slices.Clone(gcpPermissions)
		if in.Samples {
			perms = append(perms, gcpSamplePermissions...)
		}
		s.Permissions = perms
		s.Summary = "A read-only role of its own in your Google Cloud project, used by a service account or by your own sign-in."
		s.Reads = []string{"Settings of storage, networks, servers, databases and clusters", "Who has which role, service accounts and the age of their keys", "The record of changes of the last days", "Names and rights of stored secrets, never their values"}
		sa := "kestiro-read@" + p + ".iam.gserviceaccount.com"
		tf := fmt.Sprintf(`resource "google_project_iam_custom_role" "kestiro" {
  project = "%[1]s"
  role_id = "kestiroReadOnly"
  title   = "Kestiro read-only"
  permissions = [
%[2]s
  ]
}

resource "google_service_account" "kestiro" {
  project    = "%[1]s"
  account_id = "kestiro-read"
}

resource "google_project_iam_member" "kestiro" {
  project = "%[1]s"
  role    = google_project_iam_custom_role.kestiro.id
  member  = "serviceAccount:${google_service_account.kestiro.email}"
}`, p, lines(quoted(perms), "    ", ",\n"))
		s.Steps = []SetupStep{
			{Text: "Turn on the interfaces that Kestiro reads. The ones for services that you do not use can stay off.", Copy: []CopyText{{"Google Cloud command line", "gcloud services enable cloudresourcemanager.googleapis.com iam.googleapis.com policyanalyzer.googleapis.com --project " + p}}},
			{Text: "Make the role and the service account.", Copy: []CopyText{
				{"Google Cloud command line", "gcloud iam roles create kestiroReadOnly --project " + p + " --title \"Kestiro read-only\" \\\n  --permissions " + strings.Join(perms, ",") + "\ngcloud iam service-accounts create kestiro-read --project " + p + "\ngcloud projects add-iam-policy-binding " + p + " \\\n  --member serviceAccount:" + sa + " --role projects/" + p + "/roles/kestiroReadOnly"},
				{"Terraform", tf}}},
			{Text: "Connect the project. The best way needs no key file: you sign in with gcloud and Kestiro acts as the service account.", Copy: []CopyText{
				{"Without a key", "gcloud iam service-accounts add-iam-policy-binding " + sa + " --project " + p + " \\\n  --member user:YOUR_EMAIL --role roles/iam.serviceAccountTokenCreator\nkestiro accounts connect gcp --account " + p + " --use-cli --impersonate " + sa},
				{"With a key file", "gcloud iam service-accounts keys create kestiro-key.json --iam-account " + sa + "\nkestiro accounts connect gcp --account " + p + " --secret-file kestiro-key.json\nrm kestiro-key.json"}}},
		}
		ref.Example = "my-project-123"
		s.Fields = []SetupField{ref,
			{Name: "impersonate", Label: "Service account to act as", Help: "Only when you sign in with gcloud.", Example: sa},
			{Name: "use_cli", Label: "Use the gcloud sign-in of this computer", Help: "No key is stored."}}
		s.Secret = &SetupField{Name: "secret", Label: "Key file", Help: "The JSON key file of the service account. Leave it empty when you use gcloud."}
		s.Prove = proof("give the project the label " + MarkName + " with the value " + mark + " (gcloud projects update " + p + " --update-labels " + MarkName + "=" + mark + ")")
		s.Limits = []string{"Roles that are given on the folder or organization above the project need resourcemanager.organizations.getIamPolicy there. Without it Kestiro says that it could not read them.", "Google gives no location for sign-ins to Google Cloud. Connect Google Workspace for that."}
	case Azure:
		sub := orElse(in.Ref, "SUBSCRIPTION_ID")
		s.Permissions = slices.Clone(azurePermissions)
		s.Summary = "A read-only role of its own on your Azure subscription, used by an app registration or by your own sign-in."
		s.Reads = []string{"Settings of storage, networks, servers, databases, key vaults and clusters", "Who has which role on the subscription", "Names and dates of the keys in key vaults, never their values", "The record of changes of the last days"}
		data := "[]"
		if in.Samples {
			data = "[" + strings.Join(quoted(azureSamplePermissions), ", ") + "]"
			s.Permissions = append(s.Permissions, azureSamplePermissions...)
		}
		role := fmt.Sprintf(`{
  "Name": "Kestiro read-only",
  "Description": "Reads settings for security checks",
  "Actions": [
%s
  ],
  "NotActions": [],
  "DataActions": %s,
  "NotDataActions": [],
  "AssignableScopes": ["/subscriptions/%s"]
}`, lines(quoted(azurePermissions), "    ", ",\n"), data, sub)
		s.Steps = []SetupStep{
			{Text: "Make the role.", Copy: []CopyText{{"Azure command line", "cat > kestiro-role.json <<'EOF'\n" + role + "\nEOF\naz role definition create --role-definition kestiro-role.json"}, {"Role only", role}}},
			{Text: "Connect the subscription with your own sign-in, or make an app registration for it.", Copy: []CopyText{
				{"Your own sign-in", "az login\naz role assignment create --assignee YOUR_EMAIL --role \"Kestiro read-only\" --scope /subscriptions/" + sub + "\nkestiro accounts connect azure --account " + sub + " --use-cli"},
				{"App registration", "az ad sp create-for-rbac --name kestiro-read-only --role \"Kestiro read-only\" --scopes /subscriptions/" + sub + "\n# It prints appId, password and the directory. Kestiro asks for the password, so it is not in your command history:\nkestiro accounts connect azure --account " + sub + " --client-id APP_ID --directory DIRECTORY_ID"}}},
		}
		ref.Example = "00000000-0000-0000-0000-000000000000"
		s.Fields = []SetupField{ref,
			{Name: "directory", Label: "Directory ID", Help: "Shown in the Azure portal under Microsoft Entra ID, Overview.", Example: ref.Example},
			{Name: "client_id", Label: "Application ID", Help: "Of the app registration.", Example: ref.Example},
			{Name: "use_cli", Label: "Use the az sign-in of this computer", Help: "No secret is stored."}}
		s.Secret = &SetupField{Name: "secret", Label: "Client secret", Help: "Of the app registration. Leave it empty when you use az."}
		s.Prove = proof("give the subscription the tag " + MarkName + " with the value " + mark + " (az tag update --resource-id /subscriptions/" + sub + " --operation merge --tags " + MarkName + "=" + mark + ")")
		s.Limits = []string{"Azure names people only by a number. Connect Microsoft Entra too, and Kestiro shows their names."}
	case Entra:
		dir := orElse(in.Ref, "DIRECTORY_ID")
		s.Permissions = slices.Clone(graphPermissions)
		s.Summary = "An app registration in Microsoft Entra that may only read. An administrator allows it once."
		s.Reads = []string{"People, groups, roles and who has a second sign-in step", "Apps, their rights and their secrets' end dates, never the secrets", "Sign-ins and changes of the last days"}
		s.Steps = []SetupStep{
			{Text: "Make the app and give it the read rights.", Copy: []CopyText{{"Azure command line", "APP=$(az ad app create --display-name \"Kestiro read-only\" --query appId -o tsv)\naz ad sp create --id $APP\nGRAPH=00000003-0000-0000-c000-000000000000\nfor P in " + strings.Join(graphPermissions, " ") + "; do\n  ID=$(az ad sp show --id $GRAPH --query \"appRoles[?value=='$P'].id\" -o tsv)\n  az ad app permission add --id $APP --api $GRAPH --api-permissions $ID=Role\ndone\naz ad app permission admin-consent --id $APP\naz ad app credential reset --id $APP --years 1 --query password -o tsv\necho \"Application ID: $APP\""}},
				Where: "Or in the portal: Microsoft Entra ID, App registrations, New registration. Then API permissions, Add a permission, Microsoft Graph, Application permissions: " + strings.Join(graphPermissions, ", ") + ". Then Grant admin consent, and Certificates and secrets, New client secret."},
			{Text: "Connect the directory. Kestiro asks for the client secret.", Copy: []CopyText{{"Kestiro", "kestiro accounts connect entra --account " + dir + " --client-id APP_ID"}}},
		}
		ref.Example = "00000000-0000-0000-0000-000000000000"
		s.Fields = []SetupField{ref, {Name: "client_id", Label: "Application ID", Help: "Of the app registration.", Example: ref.Example, Required: true}}
		s.Secret = &SetupField{Name: "secret", Label: "Client secret", Help: "The value, not its ID.", Required: true}
		s.Limits = []string{"Sign-ins, last use and second steps need a Microsoft Entra ID P1 licence. Without it Kestiro says what it could not read."}
	case Workspace:
		s.Permissions = slices.Clone(WorkspaceScopes)
		s.Summary = "A Google service account that may read your Workspace directory and logs as one of your administrators."
		s.Reads = []string{"People, administrator roles and who has a second sign-in step", "Apps that people allowed, and what they may do", "Sign-ins and changes of the last days"}
		s.Steps = []SetupStep{
			{Text: "Make a service account with a key in any Google Cloud project of yours. It needs no role in the project.", Copy: []CopyText{{"Google Cloud command line", "gcloud services enable admin.googleapis.com --project PROJECT_ID\ngcloud iam service-accounts create kestiro-workspace --project PROJECT_ID\ngcloud iam service-accounts keys create kestiro-workspace.json \\\n  --iam-account kestiro-workspace@PROJECT_ID.iam.gserviceaccount.com\ngcloud iam service-accounts describe kestiro-workspace@PROJECT_ID.iam.gserviceaccount.com --format 'value(oauth2ClientId)'"}}},
			{Text: "In the Google Admin console allow the number from the last command these scopes.", Where: "admin.google.com, Security, Access and data control, API controls, Manage domain-wide delegation, Add new.", Copy: []CopyText{{"Scopes", strings.Join(WorkspaceScopes, ",")}}},
			{Text: "Connect Google Workspace. The administrator is the person whose view Kestiro reads; a role that may only read users, groups, roles and reports is enough.", Copy: []CopyText{{"Kestiro", "kestiro accounts connect google-workspace --account " + orElse(in.Ref, "example.com") + " --admin-email ADMIN_EMAIL --secret-file kestiro-workspace.json"}}},
		}
		ref.Example = "example.com"
		s.Fields = []SetupField{ref, {Name: "admin_email", Label: "Administrator", Help: "The e-mail of an administrator of your Workspace.", Example: "admin@example.com", Required: true}}
		s.Secret = &SetupField{Name: "secret", Label: "Key file", Help: "The JSON key file of the service account.", Required: true}
		s.Limits = []string{"Google keeps its logs for 180 days."}
	case Okta:
		s.Permissions = []string{"Read-only administrator"}
		s.Summary = "An API token of an Okta user who is a read-only administrator."
		s.Reads = []string{"People, administrator roles and second steps", "Apps, their rights, and API tokens with their age, never the tokens", "Sign-ins and changes of the last days"}
		s.Steps = []SetupStep{
			{Text: "In the Okta admin console make a user for Kestiro and give it the role Read-only Administrator.", Where: "Security, Administrators, Add administrator.", Copy: []CopyText{}},
			{Text: "Sign in as that user and make a token. A token can do what its user can do, so do not make it as yourself.", Where: "Security, API, Tokens, Create token. Limit it to your own addresses.", Copy: []CopyText{}},
			{Text: "Connect Okta. Kestiro asks for the token.", Copy: []CopyText{{"Kestiro", "kestiro accounts connect okta --account " + orElse(in.Ref, "example.okta.com")}}},
		}
		ref.Example, ref.Help = "example.okta.com", "The address you use to sign in to Okta."
		s.Fields = []SetupField{ref}
		s.Secret = &SetupField{Name: "secret", Label: "API token", Help: "Okta ends a token that is not used for 30 days.", Required: true}
		s.Limits = []string{"Okta keeps its log for 90 days."}
	case GitHub:
		org := orElse(in.Ref, "ORGANIZATION")
		s.Permissions = []string{"Organization: Administration (read)", "Organization: Members (read)", "Organization: Webhooks (read)", "Organization: Personal access tokens (read)", "Repository: Metadata (read)", "Repository: Administration (read)"}
		s.Summary = "A fine-grained GitHub token of an organization owner that may only read."
		s.Reads = []string{"Members, owners, outside people and who has no second step", "Installed apps, webhooks and tokens of the organization with their rights", "Who can use which repository, never the code"}
		s.Steps = []SetupStep{
			{Text: "Make a fine-grained token with the organization as resource owner, access to all repositories, and these rights set to Read-only.", Where: "github.com/settings/personal-access-tokens/new. Choose an end date of at most one year.", Copy: []CopyText{{"Rights", strings.Join(s.Permissions, "\n")}}},
			{Text: "Connect the organization. Kestiro asks for the token, unless a GitHub sign-in is on this computer already.", Copy: []CopyText{{"Kestiro", "kestiro accounts connect github --account " + org}}},
		}
		ref.Example, ref.Help = "my-company", "The name in the address github.com/NAME."
		s.Fields = []SetupField{ref}
		s.Secret = &SetupField{Name: "secret", Label: "Token", Help: "It starts with github_pat_.", Required: true}
		s.Limits = []string{"Only an owner sees who has no second step.", "The log of changes needs GitHub Enterprise Cloud.", "GitHub shows the personal tokens of others only to apps, so some lines can be missing."}
	case Database:
		s.Permissions = []string{"Sign in", "Read the lists of users, rights and tables"}
		if in.Samples {
			s.Permissions = append(s.Permissions, "Read a few rows of each table to find personal data")
		}
		s.Summary = "A database user that may only read. Every session is opened as read-only, so the database itself refuses changes."
		s.Reads = []string{"Users, their rights and password rules", "Names of tables and columns", "With samples turned on: up to 200 rows of each table, kept only as a masked example"}
		pg := "CREATE ROLE kestiro_read LOGIN PASSWORD 'CHOOSE-A-PASSWORD';\nALTER ROLE kestiro_read SET default_transaction_read_only = on;\nGRANT CONNECT ON DATABASE shop TO kestiro_read;"
		my := "CREATE USER 'kestiro_read'@'%' IDENTIFIED BY 'CHOOSE-A-PASSWORD';\nGRANT SELECT ON mysql.user TO 'kestiro_read'@'%';\nGRANT SELECT ON mysql.db TO 'kestiro_read'@'%';\nGRANT SELECT ON mysql.tables_priv TO 'kestiro_read'@'%';\nGRANT SELECT ON mysql.role_edges TO 'kestiro_read'@'%'; -- MariaDB: mysql.roles_mapping"
		if in.Samples {
			pg += "\nGRANT pg_read_all_data TO kestiro_read; -- PostgreSQL 14 or newer, else GRANT SELECT on each schema"
			my += "\nGRANT SELECT ON shop.* TO 'kestiro_read'@'%';"
		} else {
			my += "\nGRANT SHOW VIEW ON shop.* TO 'kestiro_read'@'%'; -- shows the names of the tables, not what is in them"
		}
		sql := []CopyText{{"PostgreSQL", pg}, {"MySQL and MariaDB", my}}
		if in.Engine == "mysql" {
			sql[0], sql[1] = sql[1], sql[0]
		}
		s.Steps = []SetupStep{
			{Text: "Make the user in the database.", Copy: sql},
			{Text: "Connect the database. Kestiro asks for its address, for example postgres://kestiro_read:PASSWORD@db.example.com:5432/shop.", Copy: []CopyText{{"Kestiro", "kestiro accounts connect database --samples"}}},
		}
		s.Fields = []SetupField{}
		s.Secret = &SetupField{Name: "secret", Label: "Address of the database", Help: "With user, password and name of the database.", Example: "postgres://kestiro_read:PASSWORD@db.example.com:5432/shop", Required: true}
	}
	return s
}
