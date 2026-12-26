// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/cloudclient/cloudsig"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Held actions and Kestiro Cloud (GAP-002).
//
// An action held on this computer is sent to Cloud with a masked summary
// and the digest of the exact action. Cloud and paired phones answer; the
// answer comes back as a statement signed with the organization's key. This
// computer acts on it only when the signature is right and the statement
// names this computer, this request and this exact action. The local
// request then takes the answer once, so an answer can never be used again
// or for something else.
//
// The local request stays the one that counts: answering on the computer
// always works, with or without a connection, and when the time runs out
// the action is denied here.

// States of a relayed request.
const (
	relaySent   = "sent"            // Cloud has it and waits for an answer
	relayTrust  = "untrusted_phone" // approved on a phone this computer does not trust yet
	relayClosed = "closed"          // nothing more to do
)

// minCloudTTL is the shortest time Cloud accepts; the local deadline still
// decides.
const minCloudTTL = 30 * time.Second

// answerWait is how long one question to Cloud stays open for an answer.
const answerWait = 25 * time.Second

type relayed struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// relayApprovals sends held actions to Cloud and brings answers back until
// ctx ends.
func (w *CloudWorker) relayApprovals(ctx context.Context) {
	active := map[string]relayed{}
	defer func() {
		for _, r := range active {
			r.cancel()
			<-r.done
		}
	}()
	t := time.NewTicker(w.Poll)
	defer t.Stop()
	for {
		err := w.relayStep(ctx, active)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			err = fmt.Errorf("held actions could not be read for Kestiro Cloud: %w", err)
		}
		w.note("relay", err)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (w *CloudWorker) relayStep(ctx context.Context, active map[string]relayed) error {
	share, err := LoadSharing(w.Home)
	if err != nil {
		w.note("sharing", err)
	}
	if _, err := w.appr.ExpireDue(ctx); err != nil {
		return err
	}
	pending := map[string]bool{}
	if share.Approvals {
		recs, err := w.appr.List(ctx, approvals.Filter{Status: approvals.StatusPending, Limit: 500})
		if err != nil {
			return err
		}
		for _, rec := range recs {
			pending[rec.ID] = true
			if _, ok := active[rec.ID]; ok {
				continue
			}
			rctx, cancel := context.WithCancel(ctx)
			r := relayed{cancel: cancel, done: make(chan struct{})}
			active[rec.ID] = r
			go func() { defer close(r.done); w.relayOne(rctx, rec) }()
		}
	}
	for id, r := range active {
		if !pending[id] {
			r.cancel() // answered, expired or given up here
			<-r.done
			delete(active, id)
		}
	}
	return w.closeEnded(ctx)
}

// closeEnded tells Cloud about requests that ended here while Cloud still
// waits for an answer.
func (w *CloudWorker) closeEnded(ctx context.Context) error {
	rows, err := w.DB.QueryContext(ctx, `SELECT c.local_id, c.cloud_id, c.state, a.status FROM cloud_approvals c JOIN approvals a ON a.id=c.local_id
		WHERE c.state<>? AND c.cloud_id<>'' AND a.status<>'pending' LIMIT 50`, relayClosed)
	if err != nil {
		return err
	}
	type open struct{ local, cloud, state, status string }
	var ended []open
	for rows.Next() {
		var o open
		if err := rows.Scan(&o.local, &o.cloud, &o.state, &o.status); err != nil {
			rows.Close()
			return err
		}
		ended = append(ended, o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, o := range ended {
		err := w.closeInCloud(ctx, o.local, o.cloud)
		w.note("close", err)
		if err != nil {
			break // offline: try again on the next round
		}
		if o.state == relayTrust {
			// Approved on a phone nobody trusted here in time.
			why := approvals.ErrAlreadyDecided
			if o.status == string(approvals.StatusExpired) {
				why = approvals.ErrExpired
			}
			w.sayOutcome(ctx, o.cloud, cloudclient.OutcomeNotUsed, notUsedWords(why))
		}
	}
	return nil
}

func (w *CloudWorker) closeInCloud(ctx context.Context, local, cloud string) error {
	rec, err := w.appr.Get(ctx, local)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err = w.Link.Client.CloseHeld(cctx, cloud, string(rec.Status), rec.DecidedBy, rec.Reason)
	if s := cloudclient.StatusOf(err); err != nil && (s == 0 || s >= 500) {
		return fmt.Errorf("Kestiro Cloud could not be told that a request was answered here: %w", err)
	}
	return w.setRelay(ctx, local, relayClosed, "", "")
}

func (w *CloudWorker) setRelay(ctx context.Context, local, state, statement, problem string) error {
	_, err := w.DB.ExecContext(ctx, `UPDATE cloud_approvals SET state=?, statement=?, problem=?, updated_at=? WHERE local_id=?`,
		state, statement, problem, time.Now().UTC().Format(cloudTime), local)
	if err != nil {
		return fmt.Errorf("save the relayed request: %w", err)
	}
	return nil
}

func cloudKind(r approvals.Record) string {
	switch {
	case r.Kind == "resume":
		return "kill_resume"
	case r.Source == approvals.SourceGuard:
		return "guard_call"
	case r.Source == approvals.SourceFix:
		return "fix_merge"
	case r.Source == approvals.SourceRecovery:
		return "recovery"
	case r.Source == approvals.SourceDisclosure:
		return "disclosure"
	}
	return "other"
}

// heldAction is what Cloud gets to see of a request. The whole of an
// action whose title is shortened goes along only when this computer shares
// what agents send (content); otherwise Cloud says what is not shown.
func heldAction(r approvals.Record, content bool, now time.Time) cloudclient.HeldAction {
	str := func(k string) string { s, _ := r.Data[k].(string); return redact.String(s) }
	details := map[string]any{"target": r.Target, "undo": r.UndoText()}
	for _, k := range []string{"rule_id", "server", "session_id", "answer_by", "then"} {
		if v := str(k); v != "" {
			details[k] = v
		}
	}
	if v := str(approvals.DataLeftOut); v != "" {
		details["not_shown"] = v
		// Cloud keeps 4,000 characters of a detail: a longer action is read
		// at the computer, never shown in part as if it were all of it.
		if whole := str(approvals.DataWhole); content && whole != "" && len([]rune(whole)) <= 3900 {
			details["whole_action"] = whole
		}
	}
	cut, _ := r.Data[approvals.DataCut].(bool)
	if len(r.Approvers) > 0 {
		details["approvers"] = strings.Join(r.Approvers, ", ")
	}
	ttl := max(r.ExpiresAt.Sub(now), minCloudTTL)
	h := cloudclient.HeldAction{RequestKey: r.ID, SubjectID: r.ID, ActionDigest: r.Digest, Kind: cloudKind(r), Title: approvals.Fit(r.What, 550), Summary: str("reason"),
		Details: details, Risk: "high", Agent: r.Who, Tool: str("tool"), NeedsPhone: r.Gate, ExpiresInSeconds: int(ttl.Round(time.Second) / time.Second)}
	switch {
	case r.Gate:
		h.Risk = "critical"
	case h.Kind == "guard_call" && !cut && (str("rule_id") == "default-read" || str("rule_id") == "default-write"):
		// Held because the policy asks before every change of this kind, not
		// because a rule singled this action out: the phone's signature or
		// the console sign-in is enough, without another confirmation. A
		// shortened one always asks for it.
		h.Risk = "medium"
	}
	return h
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// final reports whether asking again cannot help.
func final(err error) bool {
	s := cloudclient.StatusOf(err)
	return s >= 400 && s < 500 && s != 408 && s != 429
}

// relayOne sends one held action and waits for its answer. ctx ends when
// the request needs no answer any more.
func (w *CloudWorker) relayOne(ctx context.Context, rec approvals.Record) {
	id, ok := w.sendHeld(ctx, rec)
	if !ok {
		return
	}
	pause := 500 * time.Millisecond
	for ctx.Err() == nil {
		a, err := w.Link.Client.Answer(ctx, id, answerWait)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			w.note("answer", fmt.Errorf("Kestiro Cloud could not be asked for an answer: %w (answering on this computer works)", err))
			if final(err) {
				return
			}
			sleep(ctx, pause)
			pause = min(2*pause, 10*time.Second)
			continue
		}
		pause = 500 * time.Millisecond
		w.note("answer", nil)
		switch a.Status {
		case "pending":
		case "approved", "denied":
			w.takeAnswer(ctx, rec, id, a.Statement)
			return
		default:
			// Expired or withdrawn in Cloud: nobody can answer there any
			// more, the computer still can until its own deadline.
			_ = w.setRelay(ctx, rec.ID, relayClosed, "", "")
			return
		}
	}
}

// sendHeld sends the request until Cloud has it. A repeated send is safe:
// Cloud knows the request by this computer's id for it.
func (w *CloudWorker) sendHeld(ctx context.Context, rec approvals.Record) (string, bool) {
	pause := 500 * time.Millisecond
	share, err := LoadSharing(w.Home)
	content := err == nil && share.History && share.Content // as `kestiro cloud settings` says it
	for ctx.Err() == nil {
		sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		a, err := w.Link.Client.Hold(sctx, heldAction(rec, content, time.Now()))
		cancel()
		if err == nil {
			w.note("send", nil)
			// Saved even when ctx just ended, so Cloud is told to stop asking.
			_, err = w.DB.ExecContext(context.WithoutCancel(ctx), `INSERT INTO cloud_approvals(local_id,cloud_id,digest,state,updated_at) VALUES(?,?,?,?,?)
				ON CONFLICT(local_id) DO UPDATE SET cloud_id=excluded.cloud_id`, rec.ID, a.ID, rec.Digest, relaySent, time.Now().UTC().Format(cloudTime))
			if err != nil {
				w.note("send", fmt.Errorf("save the relayed request: %w", err))
			}
			return a.ID, true
		}
		if ctx.Err() != nil {
			return "", false
		}
		w.note("send", fmt.Errorf("a held action could not be sent to Kestiro Cloud: %w (answering on this computer works)", err))
		if final(err) {
			return "", false
		}
		sleep(ctx, pause)
		pause = min(2*pause, 5*time.Second)
	}
	return "", false
}

// takeAnswer checks a signed answer and gives it to the local request.
func (w *CloudWorker) takeAnswer(ctx context.Context, rec approvals.Record, cloudID, statement string) {
	err := w.applyAnswer(ctx, rec, cloudID, statement)
	var untrusted *UntrustedPhoneError
	switch {
	case err == nil:
		_ = w.setRelay(context.WithoutCancel(ctx), rec.ID, relayClosed, statement, "")
		w.sayOutcome(ctx, cloudID, cloudclient.OutcomeUsed, "")
	case errors.As(err, &untrusted):
		// Keep it: once a person at this computer trusts the phone, the
		// answer counts, if the request is still open then.
		w.note("phone", err)
		_ = w.setRelay(ctx, rec.ID, relayTrust, statement, err.Error())
		w.sayOutcome(ctx, cloudID, cloudclient.OutcomeUntrusted, "This computer does not trust "+untrusted.Phone.Name+" yet. If the phone shows the code "+untrusted.Phone.Code+
			", run on the computer: kestiro cloud phones trust "+untrusted.Phone.Code)
		w.awaitTrust(ctx, rec, cloudID, statement)
	case ctx.Err() != nil:
	default:
		if !errors.Is(err, approvals.ErrAlreadyDecided) && !errors.Is(err, approvals.ErrExpired) {
			w.logf("An answer from Kestiro Cloud was not used: %v", err)
		}
		_ = w.setRelay(ctx, rec.ID, relayClosed, "", err.Error())
		w.sayOutcome(ctx, cloudID, cloudclient.OutcomeNotUsed, notUsedWords(err))
	}
}

// sayOutcome tells Cloud what happened with an answer. Whoever gave it
// reads "Approved" there and must learn when the computer did not go on.
// It is only news: when it cannot be sent, nothing here changes, and other
// held actions never wait for it.
func (w *CloudWorker) sayOutcome(ctx context.Context, cloudID, outcome, note string) {
	w.said.Add(1)
	go func() {
		defer w.said.Done()
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		err := w.Link.Client.Outcome(sctx, cloudID, outcome, note)
		if err != nil && !final(err) {
			w.note("outcome", fmt.Errorf("Kestiro Cloud could not be told what happened with an answer: %w", err))
			return
		}
		w.note("outcome", nil)
	}()
}

func notUsedWords(err error) string {
	switch {
	case errors.Is(err, approvals.ErrAlreadyDecided):
		return "Somebody had already answered on the computer."
	case errors.Is(err, approvals.ErrExpired):
		return "The time had run out on the computer, so the action was denied there."
	case errors.Is(err, approvals.ErrNotApprover):
		return "The rule on the computer does not let this person approve it."
	}
	return "The computer did not accept the answer: " + err.Error()
}

func (w *CloudWorker) awaitTrust(ctx context.Context, rec approvals.Record, cloudID, statement string) {
	for ctx.Err() == nil {
		sleep(ctx, time.Second)
		err := w.applyAnswer(ctx, rec, cloudID, statement)
		var untrusted *UntrustedPhoneError
		if errors.As(err, &untrusted) || ctx.Err() != nil {
			continue
		}
		if err != nil {
			_ = w.setRelay(ctx, rec.ID, relayClosed, statement, err.Error())
			w.sayOutcome(ctx, cloudID, cloudclient.OutcomeNotUsed, notUsedWords(err))
			return
		}
		_ = w.setRelay(context.WithoutCancel(ctx), rec.ID, relayClosed, statement, "")
		w.sayOutcome(ctx, cloudID, cloudclient.OutcomeUsed, "")
		return
	}
}

// checkAnswer opens a signed answer and makes sure it is about rec.
func checkAnswer(p *cloudclient.Profile, rec approvals.Record, cloudID, statement string) (*cloudsig.Decision, error) {
	if p.SigningKey == nil {
		return nil, errors.New("this computer has no key for your organization; run kestiro cloud link --force")
	}
	if statement == "" {
		return nil, errors.New("the answer was not signed")
	}
	key, err := policy.ParsePublicKey(p.SigningKey.PublicKey, p.SigningKey.KeyID)
	if err != nil {
		return nil, fmt.Errorf("read your organization's key: %w", err)
	}
	d, err := cloudsig.OpenDecision(statement, key)
	if err != nil {
		return nil, err
	}
	switch {
	case d.OrgID != p.MachineOrgID, d.MachineID != p.MachineID:
		return nil, errors.New("the answer was given for another computer")
	case d.RequestID != rec.ID, cloudID != "" && d.ApprovalID != cloudID:
		return nil, errors.New("the answer was given for another request")
	case d.Digest != rec.Digest:
		return nil, approvals.ErrDigestMismatch
	}
	return d, nil
}

func (w *CloudWorker) applyAnswer(ctx context.Context, rec approvals.Record, cloudID, statement string) error {
	p, err := w.profile()
	if err != nil {
		return err
	}
	d, err := checkAnswer(p, rec, cloudID, statement)
	if errors.Is(err, cloudsig.ErrSignature) {
		// The organization may have changed its key since the last look.
		if p, err = w.followKey(ctx); err == nil {
			d, err = checkAnswer(p, rec, cloudID, statement)
		}
	}
	if err != nil {
		return err
	}
	by := strings.TrimSpace(d.Person)
	if by == "" {
		by = "a member of " + p.MachineOrg
	}
	roles := d.Roles
	if len(roles) == 0 {
		roles = cloudsig.RoleNames(d.Role)
	}
	ans := approvals.Decision{Approve: d.Answer == "approve", By: by, Roles: roles, Reason: d.Reason}
	if ans.Approve && len(rec.Approvers) > 0 {
		// A rule names people by the email they sign in with. The display
		// name is their own choice, so it must not match by itself.
		if !cloudsig.Named(rec.Approvers, roles, d.Email) {
			return approvals.ErrNotApprover
		}
		if !cloudsig.Named(rec.Approvers, roles, "") {
			ans.By = d.Email
		}
	}
	if d.Phone != nil {
		if err := seePhone(ctx, w.DB, d); err != nil {
			return err
		}
		ans.Presence = &approvals.Presence{KeyID: d.Phone.ID, Signature: []byte(statement)}
	}
	if ans.Approve && rec.Gate {
		if d.Phone == nil {
			return errors.New("this action needs a confirmation from a paired phone, and the answer has none")
		}
		if err := phoneTrusted(ctx, w.DB, d.Phone); err != nil {
			return err
		}
	}
	_, err = w.appr.Decide(ctx, rec.ID, ans)
	return err
}

// followKey reads the organization's current key and trusts it when the
// key this computer trusts signed the change.
func (w *CloudWorker) followKey(ctx context.Context) (*cloudclient.Profile, error) {
	hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	st, err := w.Link.Client.Heartbeat(hctx, w.Link.Version)
	if err != nil {
		return nil, err
	}
	p, err := w.profile()
	if err != nil {
		return nil, err
	}
	changed, err := p.FollowPolicyKey(st, time.Now())
	if err != nil {
		return nil, err
	}
	if changed {
		if err := p.Save(w.Home); err != nil {
			return nil, err
		}
	}
	return p, nil
}
