// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/codefreex/kestiro/pkg/codehost"
)

func authorization(header string) map[string]string {
	return map[string]string{"Authorization": header}
}

// checkBitbucket asks who the token belongs to. An access token of a
// repository or workspace has no person, so what it can see is asked instead.
func checkBitbucket(ctx context.Context, hc *http.Client, base, token string) (string, error) {
	hdr := authorization(codehost.BasicOrBearer(token))
	var u struct {
		Name string `json:"display_name"`
	}
	err := call(ctx, hc, "GET", base+"/2.0/user", nil, hdr, &u)
	if err == nil {
		return u.Name, nil
	}
	if strings.Contains(token, ":") {
		return "", err
	}
	var repos struct {
		Values []struct {
			FullName string `json:"full_name"`
		} `json:"values"`
	}
	if e := call(ctx, hc, "GET", base+"/2.0/repositories?role=member&pagelen=1", nil, hdr, &repos); e != nil {
		return "", err
	}
	if len(repos.Values) == 0 {
		return "Access token", nil
	}
	return "Access token for " + repos.Values[0].FullName, nil
}

// checkAzure lists one project. Azure DevOps answers a token it does not know
// with a sign-in page (HTTP 203 or a redirect) and not with an error.
func checkAzure(ctx context.Context, hc *http.Client, base, token string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/_apis/projects?$top=1&api-version=7.0", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "kestiro")
	for k, v := range authorization(codehost.AzureAuth(token)) {
		req.Header.Set(k, v)
	}
	c := *hc
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return "", fmt.Errorf("could not reach Azure DevOps: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNonAuthoritativeInfo, http.StatusUnauthorized, http.StatusForbidden, http.StatusFound:
		return "", fmt.Errorf("%w: HTTP %d", ErrRejected, resp.StatusCode)
	case http.StatusNotFound:
		return "", fmt.Errorf("%w: there is no organization or collection at %s", ErrInvalid, base)
	default:
		return "", fmt.Errorf("the service answered HTTP %d", resp.StatusCode)
	}
	var list struct {
		Count *int `json:"count"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&list) != nil || list.Count == nil {
		return "", fmt.Errorf("%w: the answer is not from Azure DevOps", ErrInvalid)
	}
	return strings.Trim(base[strings.Index(base, "://")+3:], "/"), nil
}

// CodeHostAccount is the connected account for a code host (it is made for
// codehost.Accounts).
func (st *Store) CodeHostAccount(ctx context.Context, k codehost.Kind) (codehost.Account, bool) {
	c, err := st.Get(ctx, string(k))
	if err != nil || !c.Connected {
		return codehost.Account{}, false
	}
	tok, err := st.Secret(ctx, string(k))
	if err != nil {
		return codehost.Account{}, false
	}
	return codehost.Account{Kind: k, Base: c.BaseURL, Name: c.Account, Token: tok}, true
}
