// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"bytes"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/core"
)

func cfgRule(id, cwe string, sev core.Severity, precise bool, title, desc, fix, cvss, fpath, pos, neg string) *Rule {
	return &Rule{ID: id, Kind: KindConfig, CWE: cwe, Severity: sev, Precise: precise, Title: title, Description: desc, Remediation: fix, CVSS: cvss,
		Fixture: &Fixture{Path: fpath, Positive: pos, Negative: neg}}
}

var (
	rDockerUnpinned = cfgRule("config.docker-base-image-unpinned", "CWE-829", core.SevLow, true,
		"Container base image not pinned",
		"The Dockerfile uses a base image without a version tag, or the moving 'latest' tag. Builds can silently pick up a different, possibly compromised, image.",
		"Pin the base image to a specific version, ideally by digest (image@sha256:...), and update it deliberately.",
		cvssSupplyChain, "Dockerfile",
		"FROM node:latest\nUSER node\nCMD [\"node\", \"server.js\"]\n",
		"FROM node:22.11-alpine\nUSER node\nCMD [\"node\", \"server.js\"]\n")
	rDockerRoot = cfgRule("config.docker-runs-as-root", "CWE-250", core.SevMedium, false,
		"Container runs as root",
		"The final image never switches to a non-root user, so the application runs as root inside the container. A bug in the app then gives an attacker root in the container and makes escapes easier.",
		"Create an unprivileged user and add USER <name> before the final CMD or ENTRYPOINT.",
		cvssLocalLow, "Dockerfile",
		"FROM python:3.12-slim\nCOPY . /app\nCMD [\"python\", \"/app/main.py\"]\n",
		"FROM python:3.12-slim\nRUN useradd -m app\nCOPY . /app\nUSER app\nCMD [\"python\", \"/app/main.py\"]\n")
	rDockerSecret = cfgRule("config.docker-secret-in-image", "CWE-798", core.SevHigh, true,
		"Secret baked into the container image",
		"An ENV or ARG instruction sets a password, token or key. The value is stored in the image layers and visible to anyone who can pull the image.",
		"Pass secrets at run time (environment from a secrets manager, Docker secrets, or BuildKit --secret mounts) instead of ENV or ARG.",
		cvssSecret, "Dockerfile",
		"FROM node:22-alpine\nENV DB_PASSWORD=Sup3rS3cretValue\nUSER node\n",
		"FROM node:22-alpine\nENV NODE_ENV=production\nUSER node\n")
	rDockerCurlSh = cfgRule("config.docker-remote-script", "CWE-494", core.SevMedium, false,
		"Build downloads and runs a script",
		"A RUN step pipes a downloaded script straight into a shell. If the download is tampered with, the image runs the attacker's code.",
		"Download to a file, check its checksum or signature, then run it; or install from a package manager.",
		cvssSupplyChain, "Dockerfile",
		"FROM debian:12\nRUN curl -fsSL https://get.example.com/install.sh | sh\nUSER nobody\n",
		"FROM debian:12\nRUN curl -fsSLo /tmp/install.sh https://get.example.com/install.sh && echo \"abc123  /tmp/install.sh\" | sha256sum -c && sh /tmp/install.sh\nUSER nobody\n")
	rDockerTLSOff = cfgRule("config.docker-tls-check-disabled", "CWE-295", core.SevMedium, true,
		"Build turns off certificate checks",
		"A step downloads with certificate checking switched off, or the image switches it off for the programs in it. Anyone on the network path can change what goes into the image or read what is sent.",
		"Remove the option. If the server uses a private certificate, copy that certificate into the image and add it to the trusted ones.",
		cvssNetMedium, "Dockerfile",
		"FROM debian:12\nRUN curl -kfsSLo /opt/tool.tar.gz https://files.example.com/tool.tar.gz\nUSER nobody\n",
		"FROM debian:12\nRUN curl -fsSLo /opt/tool.tar.gz https://files.example.com/tool.tar.gz\nUSER nobody\n")
	rDockerAddURL = cfgRule("config.docker-add-remote-url", "CWE-494", core.SevLow, true,
		"ADD fetches a remote file without a checksum",
		"ADD with a URL downloads a file at build time without verifying it.",
		"Use ADD --checksum=sha256:<hash> <url>, or download with curl and verify the checksum.",
		cvssSupplyChain, "Dockerfile",
		"FROM alpine:3.20\nADD https://example.com/tool.tar.gz /opt/\nUSER nobody\n",
		"FROM alpine:3.20\nADD --checksum=sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d https://example.com/tool.tar.gz /opt/\nUSER nobody\n")

	rComposePriv = cfgRule("config.compose-privileged", "CWE-250", core.SevHigh, true,
		"Compose service runs privileged",
		"privileged: true gives the container almost full control of the host.",
		"Remove privileged and add only the specific capabilities the service needs.",
		cvssLocalLow, "docker-compose.yml",
		"services:\n  app:\n    image: acme/app:1.4\n    privileged: true\n",
		"services:\n  app:\n    image: acme/app:1.4\n    privileged: false\n")
	rComposeSock = cfgRule("config.compose-docker-socket", "CWE-250", core.SevHigh, true,
		"Docker socket mounted into a container",
		"Mounting /var/run/docker.sock lets the container start other containers as root on the host, which is equivalent to root access.",
		"Do not mount the Docker socket. If a tool truly needs it, use a socket proxy that allows only read-only calls.",
		cvssLocalLow, "docker-compose.yml",
		"services:\n  agent:\n    image: acme/agent:2.0\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
		"services:\n  agent:\n    image: acme/agent:2.0\n    volumes:\n      - ./data:/data\n")
	rComposeHostNet = cfgRule("config.compose-host-network", "CWE-668", core.SevMedium, true,
		"Compose service uses the host network",
		"network_mode: host removes network isolation: the container can reach every service listening on the host, and its own ports are exposed directly.",
		"Use a bridge network and publish only the ports you need.",
		cvssNetMedium, "docker-compose.yml",
		"services:\n  app:\n    image: acme/app:1.4\n    network_mode: host\n",
		"services:\n  app:\n    image: acme/app:1.4\n    networks: [backend]\n")
	rComposeCaps = cfgRule("config.compose-dangerous-capabilities", "CWE-250", core.SevHigh, true,
		"Compose service gets dangerous Linux capabilities",
		"Capabilities such as SYS_ADMIN, SYS_MODULE, SYS_PTRACE or ALL let a compromised container break out or interfere with the host.",
		"Remove the entry from cap_add. Set cap_drop: [ALL] and add back only what the program cannot do without.",
		cvssLocalLow, "docker-compose.yml",
		"services:\n  app:\n    image: acme/app:1.4\n    cap_add:\n      - SYS_ADMIN\n",
		"services:\n  app:\n    image: acme/app:1.4\n    cap_drop: [ALL]\n    cap_add:\n      - NET_BIND_SERVICE\n")
	rComposeOpen = cfgRule("config.compose-isolation-off", "CWE-693", core.SevMedium, true,
		"Compose service switches off a protection of the host",
		"Docker limits which system calls a container can make and hides the processes and memory of the host from it. This setting takes such a limit away, so a flaw in the service reaches further.",
		"Remove the setting. If one system call is missing, allow that one in a seccomp profile of your own.",
		cvssLocalLow, "docker-compose.yml",
		"services:\n  app:\n    image: acme/app:1.4\n    security_opt:\n      - seccomp:unconfined\n",
		"services:\n  app:\n    image: acme/app:1.4\n    security_opt:\n      - no-new-privileges:true\n")
	rComposeHostDir = cfgRule("config.compose-host-folder", "CWE-668", core.SevMedium, true,
		"Compose service can change system folders of the host",
		"A folder that the host needs to run, such as / or /etc, is mounted into the container and can be written to. Whoever takes over the service can add accounts, change start-up files and take over the host.",
		"Mount only the folder that the service needs. Add :ro when it only reads.",
		cvssLocalLow, "docker-compose.yml",
		"services:\n  app:\n    image: acme/app:1.4\n    volumes:\n      - /etc:/host/etc\n",
		"services:\n  app:\n    image: acme/app:1.4\n    volumes:\n      - /etc/localtime:/etc/localtime:ro\n      - ./data:/data\n")
	rDockerChmod = cfgRule("config.docker-writable-by-everyone", "CWE-732", core.SevLow, true,
		"Files in the image can be changed by every user",
		"A RUN step gives every user in the container the right to write to these files. A flaw in one process is then enough to change programs or settings that another one uses.",
		"Give the files to the user that needs them (chown, or COPY --chown) and use modes such as 755 and 644.",
		cvssLocalLow, "Dockerfile",
		"FROM debian:12@sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d\nCOPY app /app\nRUN chmod -R 777 /app\nUSER nobody\n",
		"FROM debian:12@sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d\nCOPY app /app\nRUN chmod -R 755 /app && chmod 1777 /tmp\nUSER nobody\n")
	rComposeSecret = cfgRule("config.compose-secret-in-env", "CWE-798", core.SevHigh, true,
		"Secret written into the Compose file",
		"An environment variable that holds a password, token or key has its value written in the Compose file, which is usually committed to git.",
		"Reference the value from an .env file that is not committed, or use Compose secrets.",
		cvssSecret, "docker-compose.yml",
		"services:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: \"pr0d-Passw0rd!\"\n",
		"services:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}\n")
	rComposeDBPort = cfgRule("config.compose-database-port-public", "CWE-668", core.SevMedium, true,
		"Database port published on all interfaces",
		"A database or cache port is published without a host address, so Docker binds it on every network interface and bypasses host firewalls such as ufw.",
		"Bind to localhost (\"127.0.0.1:5432:5432\") or do not publish the port; let other services reach it over the Compose network.",
		cvssNetHigh, "docker-compose.yml",
		"services:\n  db:\n    image: postgres:16\n    ports:\n      - \"5432:5432\"\n",
		"services:\n  db:\n    image: postgres:16\n    ports:\n      - \"127.0.0.1:5432:5432\"\n")

	k8sPos  = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          image: acme/web:1.2\n"
	k8sSafe = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      securityContext:\n        runAsNonRoot: true\n        runAsUser: 10001\n      containers:\n        - name: web\n          image: acme/web:1.2\n          securityContext:\n            allowPrivilegeEscalation: false\n            privileged: false\n          resources:\n            limits:\n              cpu: 500m\n              memory: 256Mi\n"

	rK8sPriv = cfgRule("config.k8s-privileged", "CWE-250", core.SevHigh, true,
		"Kubernetes container runs privileged",
		"securityContext.privileged: true gives the container full access to the node.",
		"Remove privileged: true and grant only the specific capabilities needed.",
		cvssLocalLow, "k8s/deployment.yaml",
		strings.Replace(k8sSafe, "privileged: false", "privileged: true", 1), k8sSafe)
	rK8sHostNS = cfgRule("config.k8s-host-namespace", "CWE-668", core.SevHigh, true,
		"Pod shares the node's network, process or IPC namespace",
		"hostNetwork, hostPID or hostIPC lets the pod see and talk to everything on the node, including other pods' traffic and processes.",
		"Remove hostNetwork, hostPID and hostIPC unless the workload is a node agent that truly needs them.",
		cvssLocalLow, "k8s/deployment.yaml",
		strings.Replace(k8sSafe, "      securityContext:\n        runAsNonRoot", "      hostNetwork: true\n      securityContext:\n        runAsNonRoot", 1), k8sSafe)
	rK8sRoot = cfgRule("config.k8s-run-as-root", "CWE-250", core.SevMedium, false,
		"Kubernetes container may run as root",
		"Neither the pod nor the container sets runAsNonRoot: true (or a non-zero runAsUser), so the container can run as root.",
		"Set securityContext.runAsNonRoot: true and a non-zero runAsUser at pod or container level.",
		cvssLocalLow, "k8s/deployment.yaml", k8sPos, k8sSafe)
	rK8sEscalation = cfgRule("config.k8s-privilege-escalation", "CWE-269", core.SevMedium, true,
		"Container allows privilege escalation",
		"allowPrivilegeEscalation: true lets processes gain more privileges than their parent (for example through setuid binaries).",
		"Set allowPrivilegeEscalation: false.",
		cvssLocalLow, "k8s/deployment.yaml",
		strings.Replace(k8sSafe, "allowPrivilegeEscalation: false", "allowPrivilegeEscalation: true", 1), k8sSafe)
	rK8sCaps = cfgRule("config.k8s-dangerous-capabilities", "CWE-250", core.SevHigh, true,
		"Container adds dangerous Linux capabilities",
		"Capabilities such as SYS_ADMIN, NET_ADMIN, SYS_PTRACE or ALL let a compromised container break out or interfere with the node.",
		"Drop ALL capabilities and add back only narrowly needed ones such as NET_BIND_SERVICE.",
		cvssLocalLow, "k8s/deployment.yaml",
		strings.Replace(k8sSafe, "            privileged: false\n", "            privileged: false\n            capabilities:\n              add: [\"SYS_ADMIN\"]\n", 1),
		strings.Replace(k8sSafe, "            privileged: false\n", "            privileged: false\n            capabilities:\n              add: [\"NET_BIND_SERVICE\"]\n", 1))
	rK8sHostPath = cfgRule("config.k8s-host-path", "CWE-668", core.SevMedium, true,
		"Pod mounts a folder from the node",
		"A hostPath volume exposes the node's file system to the pod. Mounting /, /etc, /var/run or the container runtime socket allows taking over the node.",
		"Use persistent volumes, configMaps or emptyDir instead of hostPath.",
		cvssLocalLow, "k8s/deployment.yaml",
		k8sSafe+"      volumes:\n        - name: host\n          hostPath:\n            path: /var/run/docker.sock\n",
		k8sSafe+"      volumes:\n        - name: cache\n          emptyDir: {}\n")
	rK8sLimits = cfgRule("config.k8s-no-resource-limits", "CWE-770", core.SevLow, true,
		"Container has no resource limits",
		"Without CPU and memory limits one container can starve the node and its neighbours, turning a bug or an attack into an outage.",
		"Set resources.limits for cpu and memory (and requests) on every container.",
		cvssNetMedium, "k8s/deployment.yaml",
		strings.Replace(k8sSafe, "          resources:\n            limits:\n              cpu: 500m\n              memory: 256Mi\n", "", 1), k8sSafe)
	rK8sSecret = cfgRule("config.k8s-secret-in-env", "CWE-798", core.SevHigh, true,
		"Secret written into a Kubernetes manifest",
		"An environment variable for a password, token or key has a literal value in the manifest, so it is stored in git and visible to anyone who can read the deployment.",
		"Store the value in a Kubernetes Secret (or an external secrets manager) and reference it with valueFrom.secretKeyRef.",
		cvssSecret, "k8s/deployment.yaml",
		strings.Replace(k8sSafe, "          image: acme/web:1.2\n", "          image: acme/web:1.2\n          env:\n            - name: API_TOKEN\n              value: \"tok-8f2c1d9e7b6a5f4e\"\n", 1),
		strings.Replace(k8sSafe, "          image: acme/web:1.2\n", "          image: acme/web:1.2\n          env:\n            - name: API_TOKEN\n              valueFrom:\n                secretKeyRef: {name: web, key: token}\n", 1))
	rK8sImage = cfgRule("config.k8s-image-unpinned", "CWE-829", core.SevLow, true,
		"Kubernetes image not pinned",
		"The container image has no tag or uses 'latest', so each restart can run different code.",
		"Pin images to a version, ideally by digest.",
		cvssSupplyChain, "k8s/deployment.yaml",
		strings.Replace(k8sSafe, "acme/web:1.2", "acme/web:latest", 1), k8sSafe)

	rTFPublicBucket = cfgRule("config.terraform-public-bucket", "CWE-732", core.SevHigh, true,
		"Storage bucket is public",
		"The bucket or container is readable (or writable) by anyone on the internet.",
		"Make the bucket private, turn on public access blocks, and serve public files through a CDN with signed URLs if needed.",
		cvssInfoLeak, "infra/main.tf",
		"resource \"aws_s3_bucket_acl\" \"assets\" {\n  bucket = aws_s3_bucket.assets.id\n  acl    = \"public-read\"\n}\n",
		"resource \"aws_s3_bucket_acl\" \"assets\" {\n  bucket = aws_s3_bucket.assets.id\n  acl    = \"private\"\n}\n")
	rTFOpenSG = cfgRule("config.terraform-open-firewall", "CWE-284", core.SevHigh, true,
		"Firewall open to the whole internet on a sensitive port",
		"An ingress rule allows 0.0.0.0/0 (or ::/0) to reach SSH, RDP, a database port or all ports.",
		"Limit the source to known addresses or a VPN, or use a bastion or session manager instead of opening the port.",
		cvssNetHigh, "infra/network.tf",
		"resource \"aws_security_group\" \"web\" {\n  ingress {\n    from_port   = 22\n    to_port     = 22\n    protocol    = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n",
		"resource \"aws_security_group\" \"web\" {\n  ingress {\n    from_port   = 443\n    to_port     = 443\n    protocol    = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n")
	rTFPublicDB = cfgRule("config.terraform-public-database", "CWE-668", core.SevHigh, true,
		"Database reachable from the internet",
		"publicly_accessible = true gives the database a public address.",
		"Set publicly_accessible = false and reach the database from inside the network.",
		cvssNetHigh, "infra/db.tf",
		"resource \"aws_db_instance\" \"main\" {\n  engine              = \"postgres\"\n  publicly_accessible = true\n}\n",
		"resource \"aws_db_instance\" \"main\" {\n  engine              = \"postgres\"\n  publicly_accessible = false\n}\n")
	rTFUnencrypted = cfgRule("config.terraform-unencrypted-storage", "CWE-311", core.SevMedium, true,
		"Storage encryption turned off",
		"A database, disk or volume is created with encryption at rest disabled.",
		"Set encryption on (storage_encrypted = true / encrypted = true), using a managed key.",
		cvssInfoLeak, "infra/db.tf",
		"resource \"aws_db_instance\" \"main\" {\n  engine            = \"postgres\"\n  storage_encrypted = false\n}\n",
		"resource \"aws_db_instance\" \"main\" {\n  engine            = \"postgres\"\n  storage_encrypted = true\n}\n")
	rTFSecret = cfgRule("config.terraform-hardcoded-secret", "CWE-798", core.SevHigh, true,
		"Secret written into Terraform",
		"A password, key or token is written as a literal in Terraform code and ends up in git and in state files.",
		"Use a variable marked sensitive, fed from a secrets manager or the CI secret store, or generate it with random_password.",
		cvssSecret, "infra/db.tf",
		"resource \"aws_db_instance\" \"main\" {\n  username = \"app\"\n  password = \"Pr0dDbPassw0rd\"\n}\n",
		"resource \"aws_db_instance\" \"main\" {\n  username = \"app\"\n  password = var.db_password\n}\n")
	rTFIAMWildcard = cfgRule("config.terraform-iam-wildcard", "CWE-269", core.SevHigh, true,
		"IAM policy allows every action",
		"A policy grants Action \"*\", so whoever holds it can do anything the account allows.",
		"List only the actions and resources the role needs.",
		cvssNetCritical, "infra/iam.tf",
		"resource \"aws_iam_policy\" \"ci\" {\n  policy = jsonencode({\n    Statement = [{ Effect = \"Allow\", Action = \"*\", Resource = \"*\" }]\n  })\n}\n",
		"resource \"aws_iam_policy\" \"ci\" {\n  policy = jsonencode({\n    Statement = [{ Effect = \"Allow\", Action = [\"s3:GetObject\"], Resource = \"arn:aws:s3:::assets/*\" }]\n  })\n}\n")

	rNginxAutoindex = cfgRule("config.nginx-directory-listing", "CWE-548", core.SevMedium, true,
		"nginx lists directory contents",
		"autoindex on shows every file in a folder to visitors, including backups and files that were never meant to be linked.",
		"Set autoindex off (the default).",
		cvssInfoLeak, "nginx/nginx.conf",
		"server {\n  listen 80;\n  location /files/ {\n    autoindex on;\n  }\n}\n",
		"server {\n  listen 80;\n  location /files/ {\n    autoindex off;\n  }\n}\n")
	rNginxTLS = cfgRule("config.nginx-old-tls", "CWE-326", core.SevMedium, true,
		"nginx allows outdated TLS versions",
		"ssl_protocols enables SSLv3, TLS 1.0 or TLS 1.1, which have known weaknesses and are rejected by current browsers' security baselines.",
		"Use ssl_protocols TLSv1.2 TLSv1.3;",
		cvssNetMedium, "nginx/nginx.conf",
		"server {\n  listen 443 ssl;\n  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n}\n",
		"server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2 TLSv1.3;\n}\n")
	rNginxAlias = cfgRule("config.nginx-alias-traversal", "CWE-22", core.SevHigh, true,
		"nginx alias allows reading outside its folder",
		"A location without a trailing slash maps to an alias with one. A request such as /static../app.env then reads files from the parent folder.",
		"Make both end with a slash (location /static/ { alias /srv/static/; }) or use root instead of alias.",
		cvssNetHigh, "nginx/nginx.conf",
		"server {\n  listen 80;\n  location /static {\n    alias /srv/app/static/;\n  }\n}\n",
		"server {\n  listen 80;\n  location /static/ {\n    alias /srv/app/static/;\n  }\n}\n")
	rNginxTokens = cfgRule("config.nginx-version-disclosed", "CWE-200", core.SevLow, true,
		"nginx shows its version",
		"server_tokens on adds the nginx version to error pages and headers, which helps attackers pick exploits.",
		"Set server_tokens off; in the http block.",
		cvssInfoLeak, "nginx/nginx.conf",
		"http {\n  server_tokens on;\n}\n",
		"http {\n  server_tokens off;\n}\n")
	rNginxCORS = cfgRule("config.nginx-cors-any-origin", "CWE-942", core.SevMedium, true,
		"nginx allows cross-origin requests from any site",
		"The server sends Access-Control-Allow-Origin * or echoes the request's Origin, so any website can call it from a visitor's browser.",
		"Send Access-Control-Allow-Origin only for the exact origins that need it.",
		cvssNetMedium, "nginx/nginx.conf",
		"server {\n  location /api/ {\n    add_header Access-Control-Allow-Origin $http_origin;\n  }\n}\n",
		"server {\n  location /api/ {\n    add_header Access-Control-Allow-Origin https://app.example.com;\n  }\n}\n")

	rEnvFile = cfgRule("config.env-file-committed", "CWE-538", core.SevMedium, true,
		"Environment file with values is in the project",
		"An .env file with real values is part of the repository. These files usually hold database passwords and API keys.",
		"Remove the file from git (git rm --cached), add it to .gitignore, rotate the values it held, and commit an .env.example with empty values instead.",
		cvssSecret, ".env",
		"DATABASE_URL=postgres://app@db/app\nSTRIPE_KEY=rk-local-value\n",
		"# copy to .env.local and fill in\nDATABASE_URL=\nSTRIPE_KEY=\n")
)

func init() {
	register(rDockerUnpinned, rDockerRoot, rDockerSecret, rDockerCurlSh, rDockerTLSOff, rDockerAddURL,
		rComposePriv, rComposeSock, rComposeHostNet, rComposeSecret, rComposeDBPort,
		rComposeCaps, rComposeOpen, rComposeHostDir, rDockerChmod,
		rK8sPriv, rK8sHostNS, rK8sRoot, rK8sEscalation, rK8sCaps, rK8sHostPath, rK8sLimits, rK8sSecret, rK8sImage,
		rTFPublicBucket, rTFOpenSG, rTFPublicDB, rTFUnencrypted, rTFSecret, rTFIAMWildcard,
		rNginxAutoindex, rNginxTLS, rNginxAlias, rNginxTokens, rNginxCORS, rEnvFile)
}

var secretNameRe = regexp.MustCompile(`(?i)(?:password|passwd|pwd|secret|token|api_?key|private_?key|access_?key|credential|auth_?key|client_?secret)`)

// literalSecret reports a value that looks like a real literal secret.
func literalSecret(name, value string) bool {
	v := strings.Trim(strings.TrimSpace(value), `"'`)
	if !secretNameRe.MatchString(name) || len(v) < 6 || strings.ContainsAny(v, "${}") || isPlaceholder(v) {
		return false
	}
	low := strings.ToLower(v)
	return low != "true" && low != "false" && low != "null" && !strings.HasPrefix(low, "/run/secrets") && !strings.HasSuffix(strings.ToLower(name), "_file")
}

func configAnalyzer(rc *runCtx) []Hit {
	charts := findCharts(rc)
	hits := charts.hits(rc)
	overlays := findOverlays(rc)
	hits = append(hits, overlays.hits(rc)...)
	for _, f := range rc.files {
		if f.Test || charts.owns(f.Rel) || overlays.used[f.Rel] || !rc.reports(f.Rel) {
			continue // checked as a part of the chart or overlay
		}
		check := configCheckOf(rc, f)
		if check == nil {
			continue
		}
		b, err := rc.src.text(f.Rel)
		if err != nil {
			continue
		}
		if text := string(b); overlays.patch[f.Rel] {
			hits = append(hits, k8sDocs(yamlDocs(text), inFile(f.Rel, text), k8sPatch)...)
		} else {
			hits = append(hits, check(f.Rel, text)...)
		}
	}
	return hits
}

// configCheckOf returns the checks for a configuration file, or nil.
func configCheckOf(rc *runCtx, f File) func(rel, text string) []Hit {
	name := strings.ToLower(f.Name())
	ext := path.Ext(name)
	if strings.HasPrefix(f.Rel, ".github/") || name == "pnpm-lock.yaml" || pipelineOf(f.Rel) != nil {
		return nil
	}
	isYAML := ext == ".yml" || ext == ".yaml"
	switch {
	case name == "dockerfile" || strings.HasPrefix(name, "dockerfile.") || strings.HasSuffix(name, ".dockerfile") || name == "containerfile":
		return dockerfileHits
	case isYAML && (strings.HasPrefix(name, "docker-compose") || strings.HasPrefix(name, "compose")):
		return composeHits
	case isYAML && (strings.HasPrefix(name, "pulumi.")):
		return pulumiHits
	case isYAML:
		return yamlConfigHits
	case ext == ".json" || ext == ".template":
		return jsonConfigHits
	case ext == ".tf":
		return func(rel, text string) []Hit {
			return append(terraformHits(rel, text), terraformCloudHits(rel, text)...)
		}
	case ext == ".bicep":
		return bicepHits
	case name == "ansible.cfg":
		return ansibleSettingsHits
	case (name == "hosts" || ext == ".ini") && strings.Contains(strings.ToLower(f.Rel), "ansible") || name == "inventory":
		return ansibleInventoryHits
	case name == ".htaccess" || name == "httpd.conf" || name == "apache2.conf":
		return apacheHits
	case ext == ".conf" || ext == ".vhost" || strings.Contains(f.Rel, "sites-available/") || strings.Contains(f.Rel, "sites-enabled/"):
		return webServerHits
	case isEnvFile(name) && rc.isTracked(f.Rel):
		return envHits
	}
	return nil
}

// webServerHits tells an nginx file from an Apache one by its content.
func webServerHits(rel, text string) []Hit {
	switch {
	case apacheBlockRe.MatchString(text):
		return apacheHits(rel, text)
	case nginxBlockRe.MatchString(text) || strings.Contains(rel, "nginx"):
		return append(nginxHits(rel, text), nginxMoreHits(rel, text)...)
	}
	return nil
}

func yamlConfigHits(rel, text string) []Hit {
	switch {
	case cfnMark.MatchString(text):
		return cloudFormationHits(rel, text)
	case strings.Contains(text, "apiVersion:") && strings.Contains(text, "kind:"):
		return k8sHits(rel, text)
	}
	return ansibleHits(rel, text)
}

func jsonConfigHits(rel, text string) []Hit {
	head := text[:min(len(text), 64<<10)]
	switch {
	case cfnMark.MatchString(head) || strings.Contains(text, `"AWS::`) && strings.Contains(text, `"Resources"`):
		return cloudFormationHits(rel, text)
	case strings.Contains(head, "deploymentTemplate.json#"):
		return armHits(rel, text)
	case strings.Contains(text, `"urn:pulumi:`) || strings.Contains(head, `"terraform_version"`) && strings.Contains(text, `"planned_values"`):
		return cloudOutputHits(rel, text)
	case strings.Contains(head, `"apiVersion"`) && strings.Contains(head, `"kind"`):
		return k8sHits(rel, text)
	}
	return nil
}

func isEnvFile(name string) bool {
	if name != ".env" && !strings.HasPrefix(name, ".env.") {
		return false
	}
	for _, s := range []string{"example", "sample", "template", "dist", "defaults", "schema", "test"} {
		if strings.Contains(name, s) {
			return false
		}
	}
	return true
}

// ---- Dockerfile ----

type dockerInstr struct {
	cmd, args string
	line      int
}

func parseDockerfile(text string) []dockerInstr {
	var out []dockerInstr
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		l := strings.TrimSpace(strings.TrimRight(lines[i], "\r"))
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		start := i + 1
		for strings.HasSuffix(l, "\\") && i+1 < len(lines) {
			i++
			next := strings.TrimSpace(lines[i])
			if strings.HasPrefix(next, "#") {
				continue
			}
			l = strings.TrimSuffix(l, "\\") + " " + next
		}
		cmd, args, _ := strings.Cut(l, " ")
		out = append(out, dockerInstr{cmd: strings.ToUpper(cmd), args: strings.TrimSpace(args), line: start})
	}
	return out
}

var curlPipeRe = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|ash|dash|python3?|perl|ruby|node)\b`)

func dockerfileHits(rel, text string) []Hit {
	ins := parseDockerfile(text)
	var hits []Hit
	stages := map[string]bool{}
	lastFrom := -1
	userInFinal := ""
	for i, in := range ins {
		switch in.cmd {
		case "FROM":
			lastFrom = i
			userInFinal = ""
			f := strings.Fields(in.args)
			var image string
			for _, x := range f {
				if !strings.HasPrefix(x, "--") {
					image = x
					break
				}
			}
			for j := 0; j+1 < len(f); j++ {
				if strings.EqualFold(f[j], "AS") {
					stages[strings.ToLower(f[j+1])] = true
				}
			}
			if image == "" || image == "scratch" || stages[strings.ToLower(image)] || strings.Contains(image, "$") {
				continue
			}
			if strings.Contains(image, "@sha256:") {
				continue
			}
			nameTag := image[strings.LastIndex(image, "/")+1:]
			if !strings.Contains(nameTag, ":") || strings.HasSuffix(nameTag, ":latest") {
				hits = append(hits, Hit{Rule: rDockerUnpinned, File: rel, Line: in.line, Snippet: "FROM " + in.args})
			}
		case "USER":
			userInFinal = strings.Fields(in.args + " ")[0]
		case "ENV", "ARG":
			if tlsOffRe.MatchString(in.args) {
				hits = append(hits, Hit{Rule: rDockerTLSOff, File: rel, Line: in.line, Snippet: in.cmd + " " + in.args})
			}
			for _, kv := range dockerKVs(in.args) {
				if literalSecret(kv[0], kv[1]) {
					hits = append(hits, Hit{Rule: rDockerSecret, File: rel, Line: in.line, Snippet: maskValue(in.cmd+" "+in.args, strings.Trim(kv[1], `"'`))})
				}
			}
		case "RUN":
			if curlPipeRe.MatchString(in.args) {
				hits = append(hits, Hit{Rule: rDockerCurlSh, File: rel, Line: in.line, Snippet: "RUN " + in.args})
			}
			if tlsOffRe.MatchString(in.args) && !localURLRe.MatchString(in.args) {
				hits = append(hits, Hit{Rule: rDockerTLSOff, File: rel, Line: in.line, Snippet: "RUN " + in.args})
			}
			if m := chmodAllRe.FindStringSubmatch(in.args); m != nil && !strings.HasPrefix(m[1], "/tmp") && !strings.HasPrefix(m[1], "/var/tmp") {
				hits = append(hits, Hit{Rule: rDockerChmod, File: rel, Line: in.line, Snippet: "RUN " + in.args})
			}
		case "ADD":
			if (strings.Contains(in.args, "http://") || strings.Contains(in.args, "https://")) && !strings.Contains(in.args, "--checksum") {
				hits = append(hits, Hit{Rule: rDockerAddURL, File: rel, Line: in.line, Snippet: "ADD " + in.args})
			}
		}
	}
	if lastFrom >= 0 {
		base := strings.ToLower(ins[lastFrom].args)
		nonRootBase := strings.Contains(base, "nonroot") || strings.Contains(base, "rootless") || strings.Contains(base, "scratch")
		u := strings.ToLower(userInFinal)
		if !nonRootBase && (u == "" || u == "root" || u == "0" || strings.HasPrefix(u, "0:") || strings.HasPrefix(u, "root:")) {
			hits = append(hits, Hit{Rule: rDockerRoot, File: rel, Line: ins[lastFrom].line, Snippet: "FROM " + ins[lastFrom].args})
		}
	}
	return hits
}

// dockerKVs splits "A=1 B=2" or the legacy "A value with spaces".
func dockerKVs(args string) [][2]string {
	if !strings.Contains(strings.Fields(args + " ")[0], "=") {
		k, v, _ := strings.Cut(args, " ")
		return [][2]string{{k, strings.TrimSpace(v)}}
	}
	var out [][2]string
	for _, tok := range splitQuoted(args) {
		k, v, _ := strings.Cut(tok, "=")
		out = append(out, [2]string{k, v})
	}
	return out
}

func splitQuoted(s string) []string {
	var out []string
	var cur strings.Builder
	q := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q != 0:
			if c == q {
				q = 0
			}
			cur.WriteByte(c)
		case c == '"' || c == '\'':
			q = c
			cur.WriteByte(c)
		case c == ' ' || c == '\t':
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// ---- YAML helpers ----

func yamlDocs(text string) []*yaml.Node {
	dec := yaml.NewDecoder(bytes.NewReader([]byte(text)))
	var docs []*yaml.Node
	for {
		var n yaml.Node
		if err := dec.Decode(&n); err != nil {
			if err == io.EOF {
				break
			}
			break
		}
		if len(n.Content) > 0 {
			docs = append(docs, n.Content[0])
		}
	}
	return docs
}

// yget returns the value for key in a mapping node.
func yget(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

func ypath(n *yaml.Node, keys ...string) *yaml.Node {
	for _, k := range keys {
		n = yget(n, k)
		if n == nil {
			return nil
		}
	}
	return n
}

func ybool(n *yaml.Node) bool {
	return n != nil && n.Kind == yaml.ScalarNode && strings.EqualFold(n.Value, "true")
}

func yint(n *yaml.Node) (int, bool) {
	if n == nil || n.Kind != yaml.ScalarNode {
		return 0, false
	}
	v, err := strconv.Atoi(n.Value)
	return v, err == nil
}

func ykeyLine(n *yaml.Node, key string) int {
	if n == nil || n.Kind != yaml.MappingNode {
		return 0
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i].Line
		}
	}
	return n.Line
}

// ykey returns the key node itself.
func ykey(n *yaml.Node, key string) *yaml.Node {
	if n != nil && n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == key {
				return n.Content[i]
			}
		}
	}
	return n
}

// ---- Compose ----

var dbPorts = map[string]string{"5432": "PostgreSQL", "3306": "MySQL", "6379": "Redis", "27017": "MongoDB", "9200": "Elasticsearch",
	"11211": "Memcached", "5984": "CouchDB", "1433": "SQL Server", "9042": "Cassandra", "2379": "etcd", "8086": "InfluxDB"}

var (
	chmodAllRe = regexp.MustCompile(`\bchmod\s+(?:-\w+\s+|--\w+\s+)*(?:0?[67]77|0?666|a\+r?wx?|ugo\+r?wx?)\s+["']?(\S+)`)
	// hostFolders are what a host needs to run; docker.sock has a check of
	// its own.
	hostFolders = map[string]bool{"/": true, "/etc": true, "/root": true, "/boot": true, "/usr": true, "/bin": true, "/sbin": true, "/lib": true,
		"/var": true, "/var/lib/docker": true, "/proc": true, "/sys": true, "/dev": true, "/var/run": true, "/run": true, "/home": true}
	optionsOff = map[string]string{"seccomp=unconfined": "the filter for system calls", "apparmor=unconfined": "the AppArmor profile", "label=disable": "the SELinux label", "systempaths=unconfined": "the protection of /proc and /sys"}
)

func composeHits(rel, text string) []Hit {
	var hits []Hit
	lines := strings.Split(text, "\n")
	snip := func(line int) string {
		if line >= 1 && line <= len(lines) {
			return lines[line-1]
		}
		return ""
	}
	for _, doc := range yamlDocs(text) {
		svcs := yget(doc, "services")
		if svcs == nil || svcs.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(svcs.Content); i += 2 {
			name, svc := svcs.Content[i].Value, svcs.Content[i+1]
			add := func(r *Rule, line int, title string) {
				hits = append(hits, Hit{Rule: r, File: rel, Line: line, Snippet: snip(line), Title: title})
			}
			if ybool(yget(svc, "privileged")) {
				add(rComposePriv, ykeyLine(svc, "privileged"), fmt.Sprintf("Compose service %s runs privileged", name))
			}
			if caps := yget(svc, "cap_add"); caps != nil {
				for _, c := range caps.Content {
					if v := strings.TrimPrefix(strings.ToUpper(c.Value), "CAP_"); dangerousCaps[v] {
						add(rComposeCaps, c.Line, fmt.Sprintf("Compose service %s gets the capability %s", name, v))
						if v == "NET_ADMIN" { // what every VPN service needs
							hits[len(hits)-1].Severity = core.SevMedium
						}
					}
				}
			}
			if opts := yget(svc, "security_opt"); opts != nil {
				for _, o := range opts.Content {
					if what := optionsOff[strings.Replace(o.Value, ":", "=", 1)]; what != "" {
						add(rComposeOpen, o.Line, fmt.Sprintf("Compose service %s switches off %s", name, what))
					}
				}
			}
			for key, what := range map[string]string{"pid": "sees and can signal every process of the host", "ipc": "shares memory with the programs of the host", "userns_mode": "uses the user ids of the host"} {
				if v := yget(svc, key); v != nil && v.Value == "host" {
					add(rComposeOpen, v.Line, fmt.Sprintf("Compose service %s %s", name, what))
				}
			}
			if nm := yget(svc, "network_mode"); nm != nil && nm.Value == "host" {
				add(rComposeHostNet, nm.Line, fmt.Sprintf("Compose service %s uses the host network", name))
			}
			if vols := yget(svc, "volumes"); vols != nil {
				for _, v := range vols.Content {
					src := v.Value
					parts := strings.Split(src, ":")
					dir, readOnly := parts[0], len(parts) > 2 && slices.Contains(strings.Split(parts[2], ","), "ro")
					if v.Kind == yaml.MappingNode {
						if s := yget(v, "source"); s != nil {
							src, dir = s.Value, s.Value
						}
						readOnly = ybool(yget(v, "read_only"))
					}
					if len(dir) > 1 {
						dir = strings.TrimSuffix(dir, "/")
					}
					if hostFolders[dir] && !readOnly && (len(parts) > 1 || v.Kind == yaml.MappingNode) {
						add(rComposeHostDir, v.Line, fmt.Sprintf("Compose service %s can change %s of the host", name, dir))
					}
					if strings.Contains(src, "docker.sock") {
						add(rComposeSock, v.Line, fmt.Sprintf("Compose service %s mounts the Docker socket", name))
					}
				}
			}
			if env := yget(svc, "environment"); env != nil {
				for _, kv := range envPairs(env) {
					if literalSecret(kv.k, kv.v) {
						hits = append(hits, Hit{Rule: rComposeSecret, File: rel, Line: kv.line, Snippet: maskValue(snip(kv.line), strings.Trim(kv.v, `"'`))})
					}
				}
			}
			if ports := yget(svc, "ports"); ports != nil {
				for _, p := range ports.Content {
					hostIP, target := "", ""
					if p.Kind == yaml.MappingNode {
						if t := yget(p, "target"); t != nil {
							target = t.Value
						}
						if h := yget(p, "host_ip"); h != nil {
							hostIP = h.Value
						}
						if yget(p, "published") == nil {
							continue
						}
					} else {
						parts := strings.Split(strings.Split(p.Value, "/")[0], ":")
						switch len(parts) {
						case 1:
							continue // container port only, not published to the host
						case 2:
							target = parts[1]
						default:
							hostIP, target = strings.Join(parts[:len(parts)-2], ":"), parts[len(parts)-1]
						}
					}
					if db, ok := dbPorts[target]; ok && (hostIP == "" || hostIP == "0.0.0.0" || hostIP == "::" || hostIP == "[::]") {
						add(rComposeDBPort, p.Line, fmt.Sprintf("%s port %s of service %s is published on all interfaces", db, target, name))
					}
				}
			}
		}
	}
	return hits
}

type envPair struct {
	k, v string
	line int
}

func envPairs(env *yaml.Node) []envPair {
	var out []envPair
	switch env.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(env.Content); i += 2 {
			out = append(out, envPair{env.Content[i].Value, env.Content[i+1].Value, env.Content[i].Line})
		}
	case yaml.SequenceNode:
		for _, it := range env.Content {
			k, v, _ := strings.Cut(it.Value, "=")
			out = append(out, envPair{k, v, it.Line})
		}
	}
	return out
}

// ---- Kubernetes ----

var workloadKinds = map[string][]string{
	"Pod": {"spec"}, "Deployment": {"spec", "template", "spec"}, "StatefulSet": {"spec", "template", "spec"},
	"DaemonSet": {"spec", "template", "spec"}, "ReplicaSet": {"spec", "template", "spec"}, "Job": {"spec", "template", "spec"},
	"CronJob": {"spec", "jobTemplate", "spec", "template", "spec"}, "ReplicationController": {"spec", "template", "spec"},
}

var dangerousCaps = map[string]bool{"SYS_ADMIN": true, "NET_ADMIN": true, "ALL": true, "SYS_PTRACE": true, "SYS_MODULE": true, "DAC_READ_SEARCH": true, "SYS_RAWIO": true, "BPF": true}

// place says where a part of a document stands: the file, the line and what
// the line says.
type place func(n *yaml.Node) (file string, line int, text string)

// inFile is the place of nodes that were read from one file.
func inFile(rel, text string) place {
	lines := strings.Split(text, "\n")
	return func(n *yaml.Node) (string, int, string) { return rel, n.Line, lineAt(lines, n.Line) }
}

func k8sHits(rel, text string) []Hit { return k8sDocs(yamlDocs(text), inFile(rel, text), k8sWhole) }

// k8sDocs checks Kubernetes objects.
func k8sDocs(docs []*yaml.Node, where place, mode k8sMode) []Hit {
	partial := mode == k8sPatch
	var hits []Hit
	for _, doc := range docs {
		kind := yget(doc, "kind")
		if kind == nil {
			continue
		}
		add := func(r *Rule, n *yaml.Node, title string, sev core.Severity) {
			file, line, text := where(n)
			hits = append(hits, Hit{Rule: r, File: file, Line: line, Snippet: text, Title: title, Severity: sev})
		}
		mask := func(r *Rule, n *yaml.Node, secret string) {
			file, line, text := where(n)
			hits = append(hits, Hit{Rule: r, File: file, Line: line, Snippet: maskValue(text, secret)})
		}
		k8sOtherObjects(kind.Value, doc, mode, add, mask)
		p, ok := workloadKinds[kind.Value]
		if !ok {
			continue
		}
		spec := ypath(doc, p...)
		if spec == nil {
			continue
		}
		objName := ""
		if n := ypath(doc, "metadata", "name"); n != nil {
			objName = n.Value
		}
		for _, k := range []string{"hostNetwork", "hostPID", "hostIPC"} {
			if ybool(yget(spec, k)) {
				add(rK8sHostNS, ykey(spec, k), fmt.Sprintf("%s %s sets %s", kind.Value, objName, k), "")
			}
		}
		podSC := yget(spec, "securityContext")
		podNonRoot := ybool(yget(podSC, "runAsNonRoot"))
		podUser, podUserSet := yint(yget(podSC, "runAsUser"))
		if vols := yget(spec, "volumes"); vols != nil {
			for _, v := range vols.Content {
				if hp := yget(v, "hostPath"); hp != nil {
					sev := core.SevMedium
					if pth := yget(hp, "path"); pth != nil {
						switch {
						case pth.Value == "/" || strings.Contains(pth.Value, ".sock") || strings.HasPrefix(pth.Value, "/etc") || strings.HasPrefix(pth.Value, "/var/run") || strings.HasPrefix(pth.Value, "/proc") || strings.HasPrefix(pth.Value, "/root"):
							sev = core.SevHigh
						}
					}
					add(rK8sHostPath, hp, "", sev)
				}
			}
		}
		for _, sec := range []string{"containers", "initContainers"} {
			cs := yget(spec, sec)
			if cs == nil {
				continue
			}
			for _, c := range cs.Content {
				cname := ""
				if n := yget(c, "name"); n != nil {
					cname = n.Value
				}
				sc := yget(c, "securityContext")
				if ybool(yget(sc, "privileged")) {
					add(rK8sPriv, ykey(sc, "privileged"), fmt.Sprintf("Container %s in %s %s runs privileged", cname, kind.Value, objName), "")
				}
				if ape := yget(sc, "allowPrivilegeEscalation"); ybool(ape) {
					add(rK8sEscalation, ape, "", "")
				}
				if caps := ypath(sc, "capabilities", "add"); caps != nil {
					for _, cp := range caps.Content {
						if dangerousCaps[strings.ToUpper(strings.TrimPrefix(cp.Value, "CAP_"))] {
							add(rK8sCaps, cp, fmt.Sprintf("Container %s adds the %s capability", cname, cp.Value), "")
						}
					}
				}
				user, userSet := yint(yget(sc, "runAsUser"))
				nonRoot := ybool(yget(sc, "runAsNonRoot"))
				switch {
				case (userSet && user == 0) || (!userSet && podUserSet && podUser == 0):
					add(rK8sRoot, c, fmt.Sprintf("Container %s runs as root (runAsUser 0)", cname), "")
				case !partial && !nonRoot && !podNonRoot && !(userSet && user > 0) && !(podUserSet && podUser > 0):
					add(rK8sRoot, c, fmt.Sprintf("Container %s may run as root", cname), core.SevLow)
				}
				if !partial && ypath(c, "resources", "limits") == nil && sec == "containers" {
					add(rK8sLimits, c, fmt.Sprintf("Container %s has no resource limits", cname), "")
				}
				if img := yget(c, "image"); img != nil && !strings.Contains(img.Value, "@sha256:") && !strings.Contains(img.Value, "${") {
					nameTag := img.Value[strings.LastIndex(img.Value, "/")+1:]
					if !strings.Contains(nameTag, ":") || strings.HasSuffix(nameTag, ":latest") {
						add(rK8sImage, img, "", "")
					}
				}
				if env := yget(c, "env"); env != nil {
					for _, e := range env.Content {
						n, v := yget(e, "name"), yget(e, "value")
						if n != nil && v != nil && literalSecret(n.Value, v.Value) {
							mask(rK8sSecret, v, v.Value)
						}
					}
				}
			}
		}
	}
	return hits
}

// ---- Terraform ----

var (
	tfResourceRe = regexp.MustCompile(`(?m)^\s*resource\s+"([\w-]+)"\s+"([\w-]+)"\s*\{`)
	tfAttrRe     = regexp.MustCompile(`(?m)^\s*([\w-]+)\s*=\s*(.+?)\s*$`)
	tfSecretRe   = regexp.MustCompile(`(?mi)^\s*((?:master_)?password|secret_key|access_key|client_secret|api_key|token|private_key|admin_password)\s*=\s*"([^"]{6,})"`)
	tfWildcardRe = regexp.MustCompile(`(?m)"?[Aa]ction"?\s*[=:]\s*(?:\[\s*)?"\*"|actions\s*=\s*\[\s*"\*"\s*\]`)
	tfIngressRe  = regexp.MustCompile(`(?m)^\s*ingress\s*\{`)
	tfPortRe     = regexp.MustCompile(`(?m)^\s*(from_port|to_port)\s*=\s*(-?\d+)`)
	tfProtoRe    = regexp.MustCompile(`(?m)^\s*(?:protocol|ip_protocol)\s*=\s*"([^"]+)"`)
)

var sensitivePorts = []int{22, 3389, 3306, 5432, 6379, 27017, 9200, 11211, 1433, 5984, 2375, 2376, 23, 445}

// tfBlock returns the body of the block whose "{" ends at open.
func tfBlock(text string, open int) (string, int) {
	depth := 0
	for i := open; i < len(text); i++ {
		switch text[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return text[open : i+1], i + 1
			}
		}
	}
	return text[open:], len(text)
}

func terraformHits(rel, text string) []Hit {
	var hits []Hit
	li := newLineIndex(text)
	at := func(off int) (int, string) {
		ln := li.line(off)
		return ln, lineText(text, li, ln)
	}
	for _, m := range tfResourceRe.FindAllStringSubmatchIndex(text, -1) {
		rtype := text[m[2]:m[3]]
		body, _ := tfBlock(text, m[1]-1)
		base := m[1] - 1
		add := func(r *Rule, off int, title string) {
			ln, s := at(base + off)
			hits = append(hits, Hit{Rule: r, File: rel, Line: ln, Snippet: s, Title: title})
		}
		for _, a := range tfAttrRe.FindAllStringSubmatchIndex(body, -1) {
			k, v := body[a[2]:a[3]], strings.Trim(body[a[4]:a[5]], `"`)
			switch {
			case k == "acl" && (v == "public-read" || v == "public-read-write"):
				add(rTFPublicBucket, a[0], "")
			case k == "container_access_type" && (v == "blob" || v == "container"):
				add(rTFPublicBucket, a[0], "")
			case k == "member" && (v == "allUsers" || v == "allAuthenticatedUsers") && strings.Contains(rtype, "bucket"):
				add(rTFPublicBucket, a[0], "")
			case k == "publicly_accessible" && v == "true":
				add(rTFPublicDB, a[0], "")
			case (k == "storage_encrypted" || k == "encrypted") && v == "false":
				add(rTFUnencrypted, a[0], "")
			}
		}
		for _, sm := range tfSecretRe.FindAllStringSubmatchIndex(body, -1) {
			v := body[sm[4]:sm[5]]
			if isPlaceholder(v) {
				continue
			}
			ln, s := at(base + sm[0])
			hits = append(hits, Hit{Rule: rTFSecret, File: rel, Line: ln, Snippet: maskValue(s, v)})
		}
		if strings.Contains(rtype, "iam") || strings.Contains(rtype, "policy") {
			if w := tfWildcardRe.FindStringIndex(body); w != nil {
				add(rTFIAMWildcard, w[0], "")
			}
		}
		// Security groups: ingress blocks, and standalone rules.
		var ingress []struct {
			body string
			off  int
		}
		for _, im := range tfIngressRe.FindAllStringIndex(body, -1) {
			ib, _ := tfBlock(body, im[1]-1)
			ingress = append(ingress, struct {
				body string
				off  int
			}{ib, im[0]})
		}
		if rtype == "aws_security_group_rule" && strings.Contains(body, `"ingress"`) || rtype == "aws_vpc_security_group_ingress_rule" || rtype == "google_compute_firewall" {
			ingress = append(ingress, struct {
				body string
				off  int
			}{body, 0})
		}
		for _, ig := range ingress {
			if !strings.Contains(ig.body, "0.0.0.0/0") && !strings.Contains(ig.body, `"::/0"`) {
				continue
			}
			from, to := -1, -1
			for _, pm := range tfPortRe.FindAllStringSubmatch(ig.body, -1) {
				n, _ := strconv.Atoi(pm[2])
				if pm[1] == "from_port" {
					from = n
				} else {
					to = n
				}
			}
			proto := ""
			if pm := tfProtoRe.FindStringSubmatch(ig.body); pm != nil {
				proto = pm[1]
			}
			open := proto == "-1" || proto == "all" || (from == 0 && to >= 65535)
			hit := ""
			if !open {
				for _, sp := range sensitivePorts {
					if from >= 0 && to >= from && sp >= from && sp <= to {
						hit = strconv.Itoa(sp)
						break
					}
				}
				if rtype == "google_compute_firewall" && hit == "" {
					for _, sp := range sensitivePorts {
						if regexp.MustCompile(`"` + strconv.Itoa(sp) + `"`).MatchString(ig.body) {
							hit = strconv.Itoa(sp)
						}
					}
				}
			}
			if open {
				add(rTFOpenSG, ig.off, "Firewall open to the whole internet on all ports")
			} else if hit != "" {
				add(rTFOpenSG, ig.off, "Firewall open to the whole internet on port "+hit)
			}
		}
	}
	return hits
}

// ---- nginx ----

func nginxHits(rel, text string) []Hit {
	var hits []Hit
	add := webAdder(rel, text, &hits)
	parseNginx(text).all(func(d *directive) {
		switch d.name {
		case "autoindex":
			if d.arg(0) == "on" {
				add(rNginxAutoindex, d, "")
			}
		case "server_tokens":
			if d.arg(0) == "on" {
				add(rNginxTokens, d, "")
			}
		case "ssl_protocols":
			for _, p := range d.args {
				if p == "SSLv2" || p == "SSLv3" || p == "TLSv1" || p == "TLSv1.1" {
					add(rNginxTLS, d, "")
					break
				}
			}
		case "alias":
			// "location = /x" and "location ~ x" do not match by prefix.
			if l := d.up; l.name == "location" && (len(l.args) == 1 || len(l.args) == 2 && l.args[0] == "^~") &&
				!strings.HasSuffix(l.args[len(l.args)-1], "/") && strings.HasSuffix(d.arg(0), "/") {
				add(rNginxAlias, d, "")
			}
		case "add_header":
			if v := d.arg(1); strings.EqualFold(d.arg(0), "Access-Control-Allow-Origin") && (v == "*" || strings.HasPrefix(strings.ToLower(v), "$http_origin")) {
				add(rNginxCORS, d, "")
			}
		}
	})
	return hits
}

// ---- .env ----

var envLineRe = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$`)

func envHits(rel, text string) []Hit {
	filled := 0
	secret := false
	for _, l := range strings.Split(text, "\n") {
		m := envLineRe.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		v := strings.Trim(strings.TrimSpace(m[2]), `"'`)
		if v == "" || isPlaceholder(v) {
			continue
		}
		filled++
		if secretNameRe.MatchString(m[1]) || strings.Contains(v, "://") {
			secret = true
		}
	}
	if filled == 0 {
		return nil
	}
	h := Hit{Rule: rEnvFile, File: rel, Line: 1, Snippet: plural(filled, "variable") + " with a value"}
	if secret {
		h.Severity = core.SevHigh
	} else {
		h.Severity, h.Label = core.SevLow, core.LabelLead
		h.Description = "An environment file with values is in the project. None of its names looks like a secret now, but such a file is where one is added later."
	}
	return []Hit{h}
}
