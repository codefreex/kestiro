// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/cloudclient/cloudsig"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/store"
)

// Central policies: an Owner or Admin writes them in Kestiro Cloud, which
// signs every policy and the list of policies in force. This computer
// checks the signatures, refuses a list older than the one it has, and
// writes the files the gateways and hooks read. They keep the last good
// policies while Cloud cannot be reached.

// policyCheck is how often policies are read without a sign of change.
const policyCheck = time.Minute

const factPolicySerial = "policy_serial"

func (w *CloudWorker) followPolicies(ctx context.Context) {
	w.wakePolicy()
	t := time.NewTicker(policyCheck)
	defer t.Stop()
	var last string // the last report Cloud has
	var retry time.Duration
	for {
		var again <-chan time.Time
		if retry > 0 {
			again = time.After(retry)
		}
		select {
		case <-ctx.Done():
			return
		case <-w.policy:
		case <-t.C:
		case <-again:
		}
		_, err := w.SyncPolicies(ctx)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errUnreachable) {
			w.note("policy", fmt.Errorf("the central policies could not be read: %w; the last ones stay in force", err))
			retry = min(max(2*retry, 2*time.Second), policyCheck)
			continue
		}
		retry = 0
		w.note("policy", err)
		rep := w.machineReport(ctx, err)
		b, _ := json.Marshal(rep)
		if string(b) == last {
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		rerr := w.Link.Client.Report(rctx, rep)
		cancel()
		if rerr != nil {
			w.note("report", fmt.Errorf("Kestiro Cloud could not be told which policies this computer runs: %w", rerr))
			if retry = 5 * time.Second; final(rerr) {
				retry = policyCheck // Cloud understood and refused: asking again at once cannot help
			}
			continue
		}
		w.note("report", nil)
		last = string(b)
	}
}

// machineReport is what this computer enforces now.
func (w *CloudWorker) machineReport(ctx context.Context, problem error) cloudclient.MachineReport {
	rep := cloudclient.MachineReport{Policies: []cloudsig.PolicyRef{}, StopReach: cloudclient.ReachWhileRunning}
	if problem != nil {
		rep.PolicyProblem = problem.Error()
	}
	refs, _, err := AppliedPolicies(w.Paths)
	if err != nil && problem == nil {
		rep.PolicyProblem = err.Error()
	}
	rep.Policies = append(rep.Policies, refs...)
	if fs, err := CloudFollowers(ctx, w.DB); err == nil && slices.ContainsFunc(fs, func(f CloudFollowerInfo) bool { return f.Always }) {
		rep.StopReach = cloudclient.ReachAlways
	}
	if s, err := LoadSharing(w.Home); err == nil {
		rep.SendsContent = s.History && s.Content
	}
	rep.Recovery = w.recovery.Load()
	return rep
}

var (
	// recoveryLook is how often a new or changed database is noticed.
	recoveryLook = 10 * time.Second
	// recoveryCheck is how often the same database is asked whether its
	// changes are still recorded.
	recoveryCheck = 10 * time.Minute
)

// followRecovery checks what Recovery records on this computer and has it
// reported when that changes. It runs beside the policies, so a slow
// database never holds them up.
func (w *CloudWorker) followRecovery(ctx context.Context) {
	for ctx.Err() == nil {
		rep, err := recoveryReport(ctx, w.DB)
		if ctx.Err() != nil {
			return
		}
		w.note("recovery", err)
		if err == nil {
			if old := w.recovery.Swap(rep); old == nil || *old != *rep {
				w.wakePolicy()
			}
		}
		sleep(ctx, recoveryLook)
	}
}

func recoveryReport(ctx context.Context, db *store.DB) (*cloudclient.RecoveryReport, error) {
	if n, err := rewind.Places(ctx, db); err != nil || n == 0 {
		return &cloudclient.RecoveryReport{}, err
	}
	local, err := rewind.OpenLocal(ctx, db)
	if err != nil {
		return nil, fmt.Errorf("read what Recovery records: %w", err)
	}
	cs, err := local.Checkups(ctx, recoveryCheck)
	if err != nil {
		return nil, fmt.Errorf("read what Recovery records: %w", err)
	}
	rep := &cloudclient.RecoveryReport{Places: len(cs)}
	for _, c := range cs {
		if c.Recording {
			rep.Recording++
		}
	}
	return rep, nil
}

// AppliedPolicies lists the central policies this computer enforces and
// since when.
func AppliedPolicies(p guard.Paths) ([]cloudsig.PolicyRef, time.Time, error) {
	trusted, err := guard.TrustedKeys(p.KeysDir)
	if err != nil {
		return nil, time.Time{}, err
	}
	cs, set, err := guard.ReadCentralSet(p.CentralDir, trusted)
	if err != nil || set == nil {
		return nil, time.Time{}, err
	}
	out := []cloudsig.PolicyRef{}
	for _, r := range set.Policies {
		if guard.CentralApplies(r, cs.Team) {
			out = append(out, r)
		}
	}
	return out, cs.AppliedAt, nil
}

var errUnreachable = errors.New("Kestiro Cloud cannot be reached")

// SyncPolicies reads the central policies and applies them. changed is true
// when other policies are in force now.
func (w *CloudWorker) SyncPolicies(ctx context.Context) (changed bool, err error) {
	if err := w.fill(); err != nil {
		return false, err
	}
	rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cp, err := w.Link.Client.CentralPolicies(rctx)
	if err != nil {
		if !final(err) {
			return false, fmt.Errorf("%w (%v)", errUnreachable, err)
		}
		return false, err
	}
	p, err := w.profile()
	if err != nil {
		return false, err
	}
	st := &cloudclient.ControlState{SigningKey: cp.SigningKey, PreviousKeys: cp.PreviousKeys}
	keyChanged, err := p.FollowPolicyKey(st, time.Now())
	if err != nil {
		return false, err
	}
	if keyChanged {
		if err := p.Save(w.Home); err != nil {
			return false, err
		}
	}
	return w.applyPolicies(ctx, p, cp)
}

// trustPrefix starts the names of the files that hold an organization's
// keys for Guard. The key id ends the name, so a new key is trusted before
// the policies signed with it arrive, and the old one is removed after.
func trustPrefix(keysDir, orgID string) string {
	safe := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return '_'
	}, orgID)
	return filepath.Join(keysDir, "trusted", "kestiro-cloud-"+safe+"-")
}

// applyPolicies checks what Cloud sent and writes it for Guard. Nothing is
// written unless everything is right.
func (w *CloudWorker) applyPolicies(ctx context.Context, p *cloudclient.Profile, cp *cloudclient.CentralPolicies) (bool, error) {
	refuse := func(format string, args ...any) (bool, error) {
		return false, fmt.Errorf("the central policies were refused: "+format, args...)
	}
	if p.SigningKey == nil {
		return refuse("this computer has no key for your organization; run kestiro cloud link --force")
	}
	key, err := policy.ParsePublicKey(p.SigningKey.PublicKey, p.SigningKey.KeyID)
	if err != nil {
		return refuse("%w", err)
	}
	if cp.Statement == "" {
		return refuse("they are not signed")
	}
	set, err := cloudsig.OpenPolicySet(cp.Statement, key)
	if err != nil {
		return refuse("%w", err)
	}
	if set.OrgID != p.MachineOrgID {
		return refuse("they belong to another organization")
	}
	factName := factPolicySerial + ":" + set.OrgID
	have := int64(0)
	if v, err := getFact(ctx, w.DB, factName); err != nil {
		return false, err
	} else if v != "" {
		if have, err = strconv.ParseInt(v, 10, 64); err != nil {
			return false, fmt.Errorf("read the last central policies: %w", err)
		}
	}
	if set.Serial < have {
		return refuse("they are older (%d) than the ones this computer has (%d)", set.Serial, have)
	}
	bodies := map[string]cloudclient.CentralPolicy{}
	for _, b := range cp.Policies {
		bodies[b.SHA256] = b
	}
	type file struct {
		path string
		data []byte
	}
	var files []file
	keep := map[string]bool{guard.CentralSetFile: true}
	for _, ref := range set.Policies {
		if !guard.CentralApplies(ref, cp.Team) {
			continue
		}
		name := fmt.Sprintf("version %d of the policy for %s", ref.Version, policyFor(ref))
		b, ok := bodies[ref.SHA256]
		if !ok {
			return refuse("%s is missing", name)
		}
		if sum := sha256.Sum256([]byte(b.Body)); hex.EncodeToString(sum[:]) != ref.SHA256 {
			return refuse("%s is not the one that was signed", name)
		}
		c, err := policy.Load([]byte(b.Body), []byte(b.Signature), policy.TrustedKeys{key}, "central")
		if err != nil {
			return refuse("%s: %w", name, err)
		}
		if !c.Signature.Valid {
			return refuse("%s is not signed by your organization", name)
		}
		path := guard.CentralFile(w.Paths.CentralDir, ref.SHA256)
		files = append(files, file{path, []byte(b.Body)}, file{guard.SigPath(path), []byte(b.Signature)})
		keep[filepath.Base(path)], keep[filepath.Base(guard.SigPath(path))] = true, true
	}
	old, oldTeam := w.currentSet()
	prefix := trustPrefix(w.Paths.KeysDir, set.OrgID)
	keyFile := prefix + p.SigningKey.KeyID[:16] + ".pub"
	_, statErr := os.Stat(keyFile)
	same := old != nil && oldTeam == cp.Team && old.OrgID == set.OrgID && old.Serial == set.Serial && slices.Equal(old.Policies, set.Policies)
	if same && statErr == nil {
		return false, nil
	}
	if err := writeAtomic(keyFile, []byte(p.SigningKey.PublicKey+"\n")); err != nil {
		return false, fmt.Errorf("keep your organization's key: %w", err)
	}
	for _, f := range files {
		if err := writeAtomic(f.path, f.data); err != nil {
			return false, fmt.Errorf("save a central policy: %w", err)
		}
	}
	// The serial first: a crash after it makes this computer ask again, never
	// take an older list.
	if err := setFact(ctx, w.DB, factName, strconv.FormatInt(set.Serial, 10)); err != nil {
		return false, err
	}
	b, err := json.MarshalIndent(guard.CentralSet{OrgID: set.OrgID, Team: cp.Team, Statement: cp.Statement, AppliedAt: time.Now().UTC()}, "", "  ")
	if err != nil {
		return false, err
	}
	if err := writeAtomic(filepath.Join(w.Paths.CentralDir, guard.CentralSetFile), b); err != nil {
		return false, fmt.Errorf("save the central policies: %w", err)
	}
	keys, _ := filepath.Glob(prefix + "*.pub")
	for _, k := range keys {
		if filepath.Base(k) != filepath.Base(keyFile) {
			_ = os.Remove(k)
		}
	}
	w.dropOldPolicies(keep)
	if !same {
		w.logf("Central policies in force now: %s.", policyWords(set, cp.Team))
	}
	return !same, nil
}

func policyFor(r cloudsig.PolicyRef) string {
	if r.Scope == "global" {
		return "everyone"
	}
	return r.Scope + " " + r.Target
}

func policyWords(set *cloudsig.PolicySet, team string) string {
	var parts []string
	for _, r := range set.Policies {
		if guard.CentralApplies(r, team) {
			parts = append(parts, fmt.Sprintf("%s (version %d)", policyFor(r), r.Version))
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

func (w *CloudWorker) currentSet() (*cloudsig.PolicySet, string) {
	trusted, err := guard.TrustedKeys(w.Paths.KeysDir)
	if err != nil {
		return nil, ""
	}
	cs, set, err := guard.ReadCentralSet(w.Paths.CentralDir, trusted)
	if err != nil || set == nil {
		return nil, ""
	}
	return set, cs.Team
}

// dropOldPolicies removes files no list names any more, after a while, so a
// hook that just read the old list still finds them.
func (w *CloudWorker) dropOldPolicies(keep map[string]bool) {
	entries, err := os.ReadDir(w.Paths.CentralDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		info, err := e.Info()
		if keep[e.Name()] || err != nil || time.Since(info.ModTime()) < time.Minute {
			continue
		}
		_ = os.Remove(filepath.Join(w.Paths.CentralDir, e.Name()))
	}
}

// RemoveCentralPolicies takes an organization's policies and keys off this
// computer (it was disconnected from the organization).
func RemoveCentralPolicies(p guard.Paths, orgID string) error {
	err := os.RemoveAll(p.CentralDir)
	keys, _ := filepath.Glob(trustPrefix(p.KeysDir, orgID) + "*.pub")
	for _, k := range keys {
		err = errors.Join(err, os.Remove(k))
	}
	if err != nil {
		return fmt.Errorf("remove the central policies: %w", err)
	}
	return nil
}
