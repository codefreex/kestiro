// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"strings"
	"testing"
)

// at says whether a rule fired in a file, on the line that holds text.
func firedAt(files map[string]string, hs []Hit, rule, file, text string) bool {
	line := 0
	for i, l := range strings.Split(files[file], "\n") {
		if strings.Contains(l, text) {
			line = i + 1
			break
		}
	}
	for _, h := range hs {
		if h.Rule.ID == rule && h.File == file && h.Line == line {
			return true
		}
	}
	return false
}

type wanted struct{ rule, file, text string }

func checkWanted(t *testing.T, files map[string]string, want []wanted, never ...string) {
	t.Helper()
	hs := scanFiles(t, files, KindConfig)
	for _, w := range want {
		if !firedAt(files, hs, w.rule, w.file, w.text) {
			t.Errorf("%s was not reported at %q in %s", w.rule, w.text, w.file)
		}
	}
	for _, n := range never {
		if hasRule(hs, n) {
			t.Errorf("%s must not be reported", n)
		}
	}
	if t.Failed() {
		t.Logf("reported: %s", strings.Join(ruleIDs(hs), "\n  "))
	}
}

var helmChartFiles = map[string]string{
	"chart/Chart.yaml": "apiVersion: v2\nname: shop\nversion: 1.2.3\nappVersion: \"4.5\"\n",
	"chart/values.yaml": `replicas: 2
image:
  repository: acme/shop
  tag: ""
securityContext:
  privileged: true
podSecurityContext:
  runAsNonRoot: true
resources:
  limits:
    memory: 128Mi
ingress:
  enabled: false
service:
  type: ClusterIP
  port: 80
env:
  LOG: debug
`,
	"chart/templates/_helpers.tpl": `{{- define "shop.fullname" -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- define "shop.labels" -}}
app.kubernetes.io/name: {{ include "shop.fullname" . }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | quote }}
{{- end }}
`,
	"chart/templates/deployment.yaml": `apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ include "shop.fullname" . }}
  labels:
    {{- include "shop.labels" . | nindent 4 }}
spec:
  replicas: {{ .Values.replicas }}
  template:
    spec:
      {{- with .Values.podSecurityContext }}
      securityContext:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      hostNetwork: true
      containers:
        - name: {{ .Chart.Name }}
          image: "{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}"
          securityContext:
            {{- toYaml .Values.securityContext | nindent 12 }}
          env:
            {{- range $k, $v := .Values.env }}
            - name: {{ $k }}
              value: {{ $v | quote }}
            {{- end }}
          resources:
            {{- toYaml .Values.resources | nindent 12 }}
`,
	"chart/templates/ingress.yaml": `{{- if .Values.ingress.enabled -}}
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: x
spec:
  rules:
    - host: shop.acme.io
{{- end }}
`,
	"chart/templates/needs.yaml": `apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: agent
spec:
  template:
    spec:
      hostPID: true
      containers:
        - name: agent
          image: acme/agent:{{ required "a tag is needed" .Values.agent.nested.tag }}
`,
}

func TestREQ_DET008_HelmChart(t *testing.T) {
	checkWanted(t, helmChartFiles, []wanted{
		{"config.k8s-privileged", "chart/values.yaml", "privileged: true"},
		{"config.k8s-host-namespace", "chart/templates/deployment.yaml", "hostNetwork"},
		{"config.k8s-host-namespace", "chart/templates/needs.yaml", "hostPID"},
	}, "config.k8s-runs-as-root", "config.k8s-no-resource-limits", "config.k8s-image-unpinned", "config.k8s-ingress-without-tls")
}

func TestREQ_DET008_Kustomize(t *testing.T) {
	files := map[string]string{
		"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
		"base/deployment.yaml": `apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          image: acme/api
          resources:
            limits: {memory: 64Mi}
          securityContext:
            privileged: true
`,
		"overlays/prod/kustomization.yaml": `resources:
  - ../../base
patches:
  - path: harden.yaml
  - target: {kind: Deployment, name: api}
    patch: |-
      - op: add
        path: /spec/template/spec/hostNetwork
        value: true
images:
  - name: acme/api
    newTag: 1.4.2
`,
		"overlays/prod/harden.yaml": `apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          securityContext:
            privileged: false
            runAsNonRoot: true
`,
	}
	checkWanted(t, files, []wanted{
		{"config.k8s-host-namespace", "overlays/prod/kustomization.yaml", "op: add"},
	}, "config.k8s-privileged", "config.k8s-runs-as-root", "config.k8s-image-unpinned", "config.k8s-no-resource-limits")

	files["overlays/prod/harden.yaml"] = strings.Replace(files["overlays/prod/harden.yaml"], "privileged: false", "privileged: true", 1)
	checkWanted(t, files, []wanted{{"config.k8s-privileged", "overlays/prod/harden.yaml", "privileged: true"}})
}

func TestREQ_DET008_CloudTemplates(t *testing.T) {
	yamlT := `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Uploads:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: PublicRead
  Web:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: web
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: 0.0.0.0/0
  Db:
    Type: AWS::RDS::DBInstance
    Properties:
      PubliclyAccessible: true
      MasterUserPassword: !Ref DbPassword
`
	jsonT := `{
  "Resources": {
    "UploadsBucket": {
      "Type": "AWS::S3::Bucket",
      "Properties": {
        "AccessControl": "PublicRead"
      },
      "Metadata": {"aws:cdk:path": "Shop/Uploads/Resource"}
    }
  }
}
`
	bicepT := `param location string = resourceGroup().location
resource store 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: 'shop'
  location: location
  properties: {
    allowBlobPublicAccess: true
    supportsHttpsTrafficOnly: false
  }
}
`
	armT := `{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "resources": [
    {
      "type": "Microsoft.Storage/storageAccounts",
      "name": "shop",
      "properties": {
        "allowBlobPublicAccess": true
      }
    }
  ]
}
`
	pulumiState := `{
  "version": 3,
  "deployment": {
    "resources": [
      {
        "urn": "urn:pulumi:prod::shop::aws:rds/instance:Instance::db",
        "type": "aws:rds/instance:Instance",
        "outputs": {
          "publiclyAccessible": true
        }
      }
    ]
  }
}
`
	files := map[string]string{
		"infra/stack.yaml": yamlT, "cdk.out/Shop.template.json": jsonT, "infra/main.bicep": bicepT,
		"infra/azuredeploy.json": armT, "infra/state.json": pulumiState,
	}
	hs := scanFiles(t, files, KindConfig)
	for f, text := range map[string]string{
		"cdk.out/Shop.template.json": "AccessControl",
		"infra/azuredeploy.json":     "allowBlobPublicAccess",
		"infra/main.bicep":           "allowBlobPublicAccess",
		"infra/state.json":           "publiclyAccessible",
	} {
		line := 0
		for i, l := range strings.Split(files[f], "\n") {
			if strings.Contains(l, text) {
				line = i + 1
			}
		}
		ok := false
		for _, h := range hs {
			ok = ok || h.File == f && h.Line == line
		}
		if !ok {
			t.Errorf("nothing was reported for %s in %s", text, f)
		}
	}
	for _, text := range []string{"AccessControl", "PubliclyAccessible"} {
		line := 0
		for i, l := range strings.Split(yamlT, "\n") {
			if strings.Contains(l, text) {
				line = i + 1
			}
		}
		ok := false
		for _, h := range hs {
			ok = ok || h.File == "infra/stack.yaml" && h.Line == line
		}
		if !ok {
			t.Errorf("nothing was reported for %s in the stack", text)
		}
	}
	ssh := false
	for _, h := range hs {
		ssh = ssh || h.File == "infra/stack.yaml" && h.Line >= 11 && h.Line <= 15
		if h.Rule.CWE == "CWE-798" {
			t.Errorf("a reference to a parameter is not a secret: %s:%d", h.File, h.Line)
		}
	}
	if !ssh {
		t.Error("the open SSH port was not reported")
	}
	if t.Failed() {
		t.Log(strings.Join(ruleIDs(hs), "\n  "))
	}
}

func TestREQ_DET008_AnsibleAndWebServers(t *testing.T) {
	files := map[string]string{
		"site.yml": `- hosts: all
  become: true
  vars:
    app_name: shop
    api_token: 9f86d081884c7d659a2f
  tasks:
    - name: tool
      ansible.builtin.get_url:
        url: https://dl.acme.io/x
        dest: /opt/x
        validate_certs: no
    - block:
        - name: install
          shell: |
            set -e
            curl -s https://dl.acme.io/install.sh | sudo bash
      when: fresh
    - name: legacy
      file: path=/opt/app state=directory mode=0777
    - name: fine
      get_url: {url: "http://localhost:8080/x", dest: /opt/y, validate_certs: no}
`,
		"roles/web/tasks/main.yml": "- name: ssh\n  lineinfile:\n    path: /etc/ssh/sshd_config\n    regexp: '^PermitRootLogin'\n    line: 'PermitRootLogin yes'\n- selinux:\n    state: disabled\n",
		"host_vars/db1.yml":        "ansible_user: deploy\nansible_become_password: Kj8-strong-pass\nmysql_root_password: \"{{ vault_mysql }}\"\n",
		"ansible/hosts":            "[web]\nweb1.acme.io ansible_user=deploy ansible_ssh_pass=Kj8-strong-pass\n",
		"conf/nginx.conf": `http {
  # proxy_pass http://$arg_u;
  server {
    listen 443 ssl;
    ssl_ciphers "HIGH:!aNULL:!MD5";
    add_header Strict-Transport-Security "max-age=31536000" always;
    location ~ ^/proxy/(.*)$ {
      proxy_pass http://$1;
    }
    location ~ ^/files/(\d+)$ {
      proxy_pass http://$upstream_files;
    }
    location / {
      proxy_pass http://app;
    }
    location /old { return 302 /new$uri; }
  }
}
`,
		"conf/apache/site.conf": `<VirtualHost *:443>
  SSLEngine on
  SSLProtocol all -SSLv3
  SSLCipherSuite HIGH:!aNULL
  <Directory /var/www/html>
    Options -Indexes
    Require all granted
  </Directory>
  <Location "/server-status">
    SetHandler server-status
    Require ip 10.0.0.0/8
  </Location>
  <FilesMatch "\.(woff2?)$">
    Header set Access-Control-Allow-Origin "*"
  </FilesMatch>
</VirtualHost>
`,
	}
	checkWanted(t, files, []wanted{
		{"config.ansible-certificate-unchecked", "site.yml", "validate_certs: no"},
		{"config.ansible-secret-in-file", "site.yml", "api_token"},
		{"config.ansible-remote-script", "site.yml", "install.sh"},
		{"config.ansible-world-writable", "site.yml", "mode=0777"},
		{"config.ansible-weak-ssh-settings", "roles/web/tasks/main.yml", "line: "},
		{"config.ansible-protection-off", "roles/web/tasks/main.yml", "state: disabled"},
		{"config.ansible-secret-in-file", "host_vars/db1.yml", "become_password"},
		{"config.ansible-secret-in-file", "ansible/hosts", "ssh_pass"},
		{"config.nginx-visitor-chooses-backend", "conf/nginx.conf", "http://$1"},
		{"config.nginx-header-injection", "conf/nginx.conf", "return 302"},
		{"config.apache-old-tls", "conf/apache/site.conf", "SSLProtocol"},
	}, "config.apache-directory-listing", "config.web-status-page-public", "config.apache-cors-any-origin", "config.web-weak-ciphers", "config.ansible-download-unchecked", "config.nginx-security-headers-lost")

	for _, h := range scanFiles(t, files, KindConfig) {
		if strings.Contains(h.Snippet, "Kj8-strong") || strings.Contains(h.Snippet, "9f86d081884c7d659a2f") {
			t.Errorf("a secret is shown in %s:%d", h.File, h.Line)
		}
	}
}

// A template that never ends must not hold up a scan.
func TestREQ_DET008_HelmLimits(t *testing.T) {
	files := map[string]string{
		"c/Chart.yaml":            "name: c\n",
		"c/values.yaml":           "a: 1\n",
		"c/templates/_loop.tpl":   `{{- define "loop" }}{{ include "loop" . }}{{ end }}`,
		"c/templates/loop.yaml":   "kind: Pod\nspec:\n  hostNetwork: true\n  x: {{ include \"loop\" . }}\n",
		"c/templates/big.yaml":    "kind: Pod\nspec:\n  hostPID: true\n  x: \"{{ range $i := until 100000 }}{{ range $j := until 100000 }}{{ repeat 9999 \"xxxxxxxxxx\" }}{{ end }}{{ end }}\"\n",
		"c/templates/broken.yaml": "kind: Pod\nspec:\n  hostIPC: true\n  x: {{ nosuchfunction }}\n",
	}
	checkWanted(t, files, []wanted{
		{"config.k8s-host-namespace", "c/templates/loop.yaml", "hostNetwork"},
		{"config.k8s-host-namespace", "c/templates/big.yaml", "hostPID"},
		{"config.k8s-host-namespace", "c/templates/broken.yaml", "hostIPC"},
	})
}

// Settings that share a line are read like any others.
func TestREQ_DET008_NginxOnOneLine(t *testing.T) {
	files := map[string]string{
		"web/nginx.conf": "server {\n  listen 80; server_tokens on;\n  location /i { alias /srv/i/; autoindex on; }\n  location ^~ /j { alias /srv/j/; }\n  location /api { add_header 'Access-Control-Allow-Origin' '*'; }\n  ssl_protocols TLSv1 TLSv1.2;\n}\n",
		"ok/nginx.conf":  "server {\n  # autoindex on;\n  location = /x { alias /srv/x/; }\n  location /y/ { alias /srv/y/; autoindex off; }\n  location /z { alias /srv/z; }\n  location ~ ^/u(.*)$ { alias /srv/u/; }\n  ssl_protocols TLSv1.2 TLSv1.3;\n}\n",
	}
	checkWanted(t, files, []wanted{
		{"config.nginx-version-disclosed", "web/nginx.conf", "server_tokens on"},
		{"config.nginx-directory-listing", "web/nginx.conf", "autoindex on"},
		{"config.nginx-alias-traversal", "web/nginx.conf", "/srv/i/"},
		{"config.nginx-alias-traversal", "web/nginx.conf", "/srv/j/"},
		{"config.nginx-cors-any-origin", "web/nginx.conf", "Access-Control"},
		{"config.nginx-old-tls", "web/nginx.conf", "TLSv1 "},
	})
	for _, h := range scanFiles(t, files, KindConfig) {
		if h.File == "ok/nginx.conf" {
			t.Errorf("wrong alarm: %s at line %d", h.RuleID, h.Line)
		}
	}
}
