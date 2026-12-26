// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rotate

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// Secret stores that are reached over the network. Each reads the sign-in it
// needs from the environment variables its own command line tool uses.

var (
	regionRe  = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]+)+-\d$`)
	smNameRe  = regexp.MustCompile(`^[A-Za-z0-9/_+=.@\-]{1,512}$`)
	pathRe    = regexp.MustCompile(`^[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)+$`)
	k8sNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.\-]{0,251}[a-z0-9])?/[a-z0-9]([a-z0-9.\-]{0,251}[a-z0-9])?$`)
	dataKeyRe = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,253}$`)
)

func parseOnlineStore(kind, rest, spec string) (Store, error, bool) {
	p := strings.Split(rest, ":")
	bad := func(form string) (Store, error, bool) {
		return nil, core.Usage("--store %q: use %s", spec, form), true
	}
	switch kind {
	case "gitlab-ci":
		if len(p) != 2 || !pathRe.MatchString(p[0]) || !secretNameRe.MatchString(p[1]) {
			return bad("gitlab-ci:<group/project>:<NAME>")
		}
		return &GitLabStore{Project: p[0], Variable: p[1]}, nil, true
	case "aws-secrets":
		if len(p) < 2 || len(p) > 3 || !regionRe.MatchString(p[0]) || !smNameRe.MatchString(p[1]) || len(p) == 3 && !dataKeyRe.MatchString(p[2]) {
			return bad("aws-secrets:<region>:<name> or aws-secrets:<region>:<name>:<key>")
		}
		s := &AWSSecretsStore{Region: p[0], Secret: p[1]}
		if len(p) == 3 {
			s.Key = p[2]
		}
		return s, nil, true
	case "vault":
		if len(p) != 2 || !pathRe.MatchString(p[0]) || !dataKeyRe.MatchString(p[1]) {
			return bad("vault:<mount>/<path>:<key>")
		}
		mount, path, _ := strings.Cut(p[0], "/")
		return &VaultStore{Mount: mount, Path: path, Key: p[1]}, nil, true
	case "kubernetes", "k8s":
		if len(p) != 2 || !k8sNameRe.MatchString(p[0]) || !dataKeyRe.MatchString(p[1]) {
			return bad("kubernetes:<namespace>/<name>:<key>")
		}
		ns, name, _ := strings.Cut(p[0], "/")
		return &KubernetesStore{Namespace: ns, Secret: name, Key: p[1]}, nil, true
	}
	return nil, nil, false
}

func storeClient() *http.Client { return Options{}.client() }

// GitLabStore sets a CI/CD variable of a GitLab project. It uses GITLAB_TOKEN,
// and GITLAB_URL for a server of your own.
type GitLabStore struct{ Project, Variable string }

func (g *GitLabStore) Name() string {
	return "GitLab CI/CD variable " + g.Variable + " in " + g.Project
}

func (g *GitLabStore) Ready(ctx context.Context) error {
	if os.Getenv("GITLAB_TOKEN") == "" {
		return errors.New("set GITLAB_TOKEN to a token that may change the project's variables")
	}
	_, err := g.value(ctx)
	return err
}

func (g *GitLabStore) call(ctx context.Context, method string, form url.Values) (int, []byte, error) {
	u := base(os.Getenv("GITLAB_URL"), "https://gitlab.com") + "/api/v4/projects/" + url.PathEscape(g.Project) + "/variables/" + g.Variable
	h := map[string]string{"PRIVATE-TOKEN": os.Getenv("GITLAB_TOKEN")}
	var body []byte
	if form != nil {
		h["Content-Type"], body = "application/x-www-form-urlencoded", []byte(form.Encode())
	}
	return httpJSON(ctx, storeClient(), method, u, h, body)
}

func (g *GitLabStore) value(ctx context.Context) (string, error) {
	code, b, err := g.call(ctx, http.MethodGet, nil)
	if err != nil {
		return "", err
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("GitLab answered %d for the variable %s", code, g.Variable)
	}
	var v struct{ Value string }
	return v.Value, json.Unmarshal(b, &v)
}

func (g *GitLabStore) Contains(ctx context.Context, old Credential) (bool, bool, error) {
	v, err := g.value(ctx)
	return strings.Contains(v, old.Value), err == nil, err
}

func (g *GitLabStore) swap(ctx context.Context, from, to Credential) error {
	v, err := g.value(ctx)
	if err != nil {
		return err
	}
	nv, err := swapValue(v, from, to)
	if err != nil {
		return err
	}
	code, _, err := g.call(ctx, http.MethodPut, url.Values{"value": {nv}})
	if err == nil && code != http.StatusOK {
		err = fmt.Errorf("GitLab answered %d", code)
	}
	return err
}

func (g *GitLabStore) Replace(ctx context.Context, old, nc Credential) error {
	return g.swap(ctx, old, nc)
}
func (g *GitLabStore) Restore(ctx context.Context, old, nc Credential) error {
	return g.swap(ctx, nc, old)
}

// swapValue puts to in place of from inside a stored value.
func swapValue(v string, from, to Credential) (string, error) {
	if !strings.Contains(v, from.Value) {
		return "", errors.New("it does not hold the credential")
	}
	v = strings.ReplaceAll(v, from.Value, to.Value)
	if from.ID != "" && to.ID != "" {
		v = strings.ReplaceAll(v, from.ID, to.ID)
	}
	return v, nil
}

// AWSSecretsStore writes a new version of a secret in AWS Secrets Manager. It
// signs in with AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and, when set,
// AWS_SESSION_TOKEN.
type AWSSecretsStore struct {
	Region, Secret string
	// Key is the field inside a secret that holds JSON; empty: anywhere in it.
	Key string
}

func (a *AWSSecretsStore) Name() string { return "AWS secret " + a.Secret + " in " + a.Region }

func (a *AWSSecretsStore) call(ctx context.Context, action string, in map[string]string) (map[string]any, error) {
	body, _ := json.Marshal(in)
	u := base(os.Getenv("AWS_ENDPOINT_URL_SECRETS_MANAGER"), "https://secretsmanager."+a.Region+".amazonaws.com")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u+"/", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "secretsmanager."+action)
	SignV4(req, body, os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"), os.Getenv("AWS_SESSION_TOKEN"), a.Region, "secretsmanager", time.Now())
	code, b, err := httpDo(storeClient(), req)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	if code != http.StatusOK {
		t, _ := out["__type"].(string)
		return nil, fmt.Errorf("AWS answered %d %s", code, clip(t, 80))
	}
	return out, nil
}

func (a *AWSSecretsStore) value(ctx context.Context) (string, error) {
	out, err := a.call(ctx, "GetSecretValue", map[string]string{"SecretId": a.Secret})
	if err != nil {
		return "", err
	}
	s, ok := out["SecretString"].(string)
	if !ok {
		return "", errors.New("the secret holds no text")
	}
	return s, nil
}

func (a *AWSSecretsStore) Ready(ctx context.Context) error {
	if os.Getenv("AWS_ACCESS_KEY_ID") == "" || os.Getenv("AWS_SECRET_ACCESS_KEY") == "" {
		return errors.New("set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY to a key that may write the secret")
	}
	_, err := a.value(ctx)
	return err
}

func (a *AWSSecretsStore) Contains(ctx context.Context, old Credential) (bool, bool, error) {
	v, err := a.value(ctx)
	return strings.Contains(v, old.Value), err == nil, err
}

func (a *AWSSecretsStore) swap(ctx context.Context, from, to Credential) error {
	v, err := a.value(ctx)
	if err != nil {
		return err
	}
	nv := ""
	if a.Key != "" {
		var m map[string]any
		if json.Unmarshal([]byte(v), &m) != nil {
			return errors.New("the secret holds no fields")
		}
		s, _ := m[a.Key].(string)
		if s, err = swapValue(s, from, to); err != nil {
			return err
		}
		m[a.Key] = s
		b, _ := json.Marshal(m)
		nv = string(b)
	} else if nv, err = swapValue(v, from, to); err != nil {
		return err
	}
	_, err = a.call(ctx, "PutSecretValue", map[string]string{"SecretId": a.Secret, "SecretString": nv, "ClientRequestToken": requestID()})
	return err
}

func requestID() string {
	p := newPassword() + newPassword()
	return p[:36]
}

func (a *AWSSecretsStore) Replace(ctx context.Context, old, nc Credential) error {
	return a.swap(ctx, old, nc)
}
func (a *AWSSecretsStore) Restore(ctx context.Context, old, nc Credential) error {
	return a.swap(ctx, nc, old)
}

// VaultStore writes a new version of a value in Vault's KV version 2. It uses
// VAULT_ADDR, VAULT_TOKEN and, when set, VAULT_NAMESPACE.
type VaultStore struct{ Mount, Path, Key string }

func (v *VaultStore) Name() string { return "Vault value " + v.Key + " in " + v.Mount + "/" + v.Path }

func (v *VaultStore) call(ctx context.Context, method string, body []byte) (int, []byte, error) {
	h := map[string]string{"X-Vault-Token": os.Getenv("VAULT_TOKEN"), "Content-Type": "application/json"}
	if ns := os.Getenv("VAULT_NAMESPACE"); ns != "" {
		h["X-Vault-Namespace"] = ns
	}
	return httpJSON(ctx, storeClient(), method, strings.TrimRight(os.Getenv("VAULT_ADDR"), "/")+"/v1/"+v.Mount+"/data/"+v.Path, h, body)
}

func (v *VaultStore) read(ctx context.Context) (map[string]any, float64, error) {
	code, b, err := v.call(ctx, http.MethodGet, nil)
	if err != nil {
		return nil, 0, err
	}
	var a struct {
		Data struct {
			Data map[string]any `json:"data"`
			Meta struct {
				Version float64 `json:"version"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if code != http.StatusOK || json.Unmarshal(b, &a) != nil || a.Data.Data == nil {
		return nil, 0, fmt.Errorf("Vault answered %d for %s/%s", code, v.Mount, v.Path)
	}
	return a.Data.Data, a.Data.Meta.Version, nil
}

func (v *VaultStore) Ready(ctx context.Context) error {
	if os.Getenv("VAULT_ADDR") == "" || os.Getenv("VAULT_TOKEN") == "" {
		return errors.New("set VAULT_ADDR and VAULT_TOKEN")
	}
	_, _, err := v.read(ctx)
	return err
}

func (v *VaultStore) Contains(ctx context.Context, old Credential) (bool, bool, error) {
	m, _, err := v.read(ctx)
	s, _ := m[v.Key].(string)
	return strings.Contains(s, old.Value), err == nil, err
}

func (v *VaultStore) swap(ctx context.Context, from, to Credential) error {
	m, ver, err := v.read(ctx)
	if err != nil {
		return err
	}
	s, _ := m[v.Key].(string)
	if s, err = swapValue(s, from, to); err != nil {
		return err
	}
	m[v.Key] = s
	// cas: refuse to write over a change somebody else made meanwhile.
	b, _ := json.Marshal(map[string]any{"options": map[string]any{"cas": ver}, "data": m})
	code, _, err := v.call(ctx, http.MethodPost, b)
	if err == nil && code != http.StatusOK {
		err = fmt.Errorf("Vault answered %d", code)
	}
	return err
}

func (v *VaultStore) Replace(ctx context.Context, old, nc Credential) error {
	return v.swap(ctx, old, nc)
}
func (v *VaultStore) Restore(ctx context.Context, old, nc Credential) error {
	return v.swap(ctx, nc, old)
}

// KubernetesStore changes one value of a Kubernetes secret with kubectl and
// its current context. The value goes to kubectl on standard input.
type KubernetesStore struct {
	Namespace, Secret, Key string
	// Exec runs kubectl (tests replace it).
	Exec func(ctx context.Context, stdin string, args ...string) (string, error)
}

func (k *KubernetesStore) Name() string {
	return "Kubernetes secret " + k.Namespace + "/" + k.Secret + ", value " + k.Key
}

func (k *KubernetesStore) run(ctx context.Context, stdin string, args ...string) (string, error) {
	if k.Exec != nil {
		return k.Exec(ctx, stdin, args...)
	}
	cmd := exec.CommandContext(ctx, "kubectl", args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("kubectl failed: %s", clip(strings.TrimSpace(errb.String()), 200))
	}
	return out.String(), nil
}

func (k *KubernetesStore) Ready(ctx context.Context) error {
	if k.Exec == nil {
		if _, err := exec.LookPath("kubectl"); err != nil {
			return errors.New("kubectl is not installed")
		}
	}
	_, _, err := k.read(ctx)
	return err
}

// read returns the whole secret and its value k.Key.
func (k *KubernetesStore) read(ctx context.Context) (map[string]any, string, error) {
	out, err := k.run(ctx, "", "get", "secret", k.Secret, "--namespace", k.Namespace, "--output", "json")
	if err != nil {
		return nil, "", err
	}
	var s map[string]any
	if json.Unmarshal([]byte(out), &s) != nil {
		return nil, "", errors.New("kubectl sent an answer Kestiro could not read")
	}
	data, _ := s["data"].(map[string]any)
	enc, _ := data[k.Key].(string)
	b, err := base64.StdEncoding.DecodeString(enc)
	if err != nil || len(b) == 0 {
		return nil, "", fmt.Errorf("the secret has no value %s", k.Key)
	}
	return s, string(b), nil
}

func (k *KubernetesStore) Contains(ctx context.Context, old Credential) (bool, bool, error) {
	_, v, err := k.read(ctx)
	return strings.Contains(v, old.Value), err == nil, err
}

func (k *KubernetesStore) swap(ctx context.Context, from, to Credential) error {
	obj, v, err := k.read(ctx)
	if err != nil {
		return err
	}
	if v, err = swapValue(v, from, to); err != nil {
		return err
	}
	obj["data"].(map[string]any)[k.Key] = base64.StdEncoding.EncodeToString([]byte(v))
	b, _ := json.Marshal(obj)
	// The object carries its version, so a change made meanwhile is refused.
	_, err = k.run(ctx, string(b), "replace", "--filename", "-")
	return err
}

func (k *KubernetesStore) Replace(ctx context.Context, old, nc Credential) error {
	return k.swap(ctx, old, nc)
}
func (k *KubernetesStore) Restore(ctx context.Context, old, nc Credential) error {
	return k.swap(ctx, nc, old)
}
