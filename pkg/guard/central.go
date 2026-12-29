// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/cloudclient/cloudsig"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// Central policies from Kestiro Cloud live in <guard>/central: set.json
// holds the list of policies in force, signed with the organization's key,
// and every policy is a file named after its own hash with its signature
// next to it. set.json is written last, so a reader sees either the old
// policies or the new ones, never a mix. They keep working offline.

// CentralSetFile is the signed list inside the central folder.
const CentralSetFile = "set.json"

// CentralSet is the content of set.json.
type CentralSet struct {
	OrgID string `json:"org_id"`
	// Team is the team this machine belongs to; team policies apply to every
	// agent on it.
	Team      string    `json:"team,omitempty"`
	Statement string    `json:"statement"`
	AppliedAt time.Time `json:"applied_at"`
}

// CentralFile is where a central policy with this hash is kept.
func CentralFile(dir, sha string) string { return filepath.Join(dir, sha+".yaml") }

// CentralApplies reports whether a central policy concerns this machine.
// Upper and lower case do not matter in the name of a team.
func CentralApplies(ref cloudsig.PolicyRef, team string) bool {
	switch ref.Scope {
	case "global", "agent":
		return true
	case "team":
		return ref.Target != "" && strings.EqualFold(strings.TrimSpace(ref.Target), strings.TrimSpace(team))
	}
	return false
}

// centralWait is how long a missing list is looked for when its policies are
// there.
const centralWait = 250 * time.Millisecond

func hasPolicies(dir string) bool {
	files, _ := os.ReadDir(dir)
	return slices.ContainsFunc(files, func(f os.DirEntry) bool { return filepath.Ext(f.Name()) == ".yaml" })
}

// ReadCentralSet reads and checks the signed list in dir. It returns nil
// without an error when there is none.
func ReadCentralSet(dir string, trusted policy.TrustedKeys) (*CentralSet, *cloudsig.PolicySet, error) {
	if dir == "" {
		return nil, nil, nil
	}
	b, err := core.ReadFile(filepath.Join(dir, CentralSetFile))
	// While Windows replaces the list, it can be missing for some milliseconds.
	// Without the list no central policy would apply. The policies beside it
	// show that there is one, so look again for a moment.
	for end := time.Now().Add(centralWait); runtime.GOOS == "windows" && errors.Is(err, os.ErrNotExist) && hasPolicies(dir) && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
		b, err = core.ReadFile(filepath.Join(dir, CentralSetFile))
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read central policies: %w", err)
	}
	var cs CentralSet
	if err := json.Unmarshal(b, &cs); err != nil {
		return nil, nil, fmt.Errorf("read central policies: %w", err)
	}
	for _, key := range trusted {
		set, err := cloudsig.OpenPolicySet(cs.Statement, key)
		if errors.Is(err, cloudsig.ErrSignature) {
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("read central policies: %w", err)
		}
		if set.OrgID != cs.OrgID {
			break
		}
		return &cs, set, nil
	}
	return nil, nil, errors.New("the central policies on this computer are not signed by a key it trusts; run kestiro cloud sync")
}

// loadCentral loads the central policies that apply to this machine.
func loadCentral(dir string, trusted policy.TrustedKeys) ([]*policy.Compiled, []LayerInfo, error) {
	cs, set, err := ReadCentralSet(dir, trusted)
	if err != nil || set == nil {
		return nil, nil, err
	}
	var layers []*policy.Compiled
	var infos []LayerInfo
	for _, ref := range set.Policies {
		if !CentralApplies(ref, cs.Team) {
			continue
		}
		source := "central"
		if ref.Scope != "global" {
			source += " (" + ref.Scope + " " + ref.Target + ")"
		}
		path := CentralFile(dir, ref.SHA256)
		raw, err := core.ReadFile(path)
		if err != nil {
			return nil, nil, fmt.Errorf("read %s policy: %w", source, err)
		}
		if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != ref.SHA256 {
			return nil, nil, fmt.Errorf("the %s policy on this computer was changed after it was signed; run kestiro cloud sync", source)
		}
		sig, err := core.ReadFile(SigPath(path))
		if err != nil {
			return nil, nil, fmt.Errorf("read %s policy signature: %w", source, err)
		}
		c, err := policy.Load(raw, sig, trusted, source)
		if err != nil {
			return nil, nil, fmt.Errorf("load %s policy: %w", source, err)
		}
		if !c.Signature.Valid {
			return nil, nil, fmt.Errorf("the %s policy is not signed by a key this computer trusts", source)
		}
		if ref.Scope == "agent" {
			c.OnlyAgent = ref.Target
		}
		layers = append(layers, c)
		infos = append(infos, LayerInfo{Source: source, Path: path, SHA256: c.SHA256, Mode: c.Mode, Signature: c.Signature, Warnings: policy.Lint(raw)})
	}
	return layers, infos, nil
}
