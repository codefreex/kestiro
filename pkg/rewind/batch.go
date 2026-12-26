// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"
)

// StoreAPI is a store or service that has no transactions (WooCommerce,
// Shopify and similar). Recoveries against it run as an idempotent,
// resumable batch with compensation (08 B2 step 10).
//
// Connectors must honour idemKey: calling Create or Put twice with the same
// key must have the effect of one call (Shopify and Stripe accept an
// Idempotency-Key header; connectors for APIs without one store the key in
// the object's metadata and look it up first).
type StoreAPI interface {
	Get(ctx context.Context, object, id string) (Row, bool, error)
	Put(ctx context.Context, object, id string, fields Row, idemKey string) error
	Create(ctx context.Context, object string, fields Row, idemKey string) (string, error)
	Delete(ctx context.Context, object, id string, idemKey string) error
}

// BatchOp is one store operation.
type BatchOp string

const (
	BatchUpdate BatchOp = "update"
	BatchCreate BatchOp = "create"
	BatchDelete BatchOp = "delete"
)

// BatchStep is one operation of a store recovery.
type BatchStep struct {
	Seq    int     `json:"seq"`
	Object string  `json:"object"` // e.g. "orders"
	ID     string  `json:"id,omitempty"`
	Op     BatchOp `json:"op"`
	Fields Row     `json:"fields,omitempty"`
	// Before is the object's state before this step (for compensation).
	Before Row `json:"before,omitempty"`
}

// Journal states.
const (
	JournalStarted     = "started"
	JournalDone        = "done"
	JournalCompensated = "compensated"
	// JournalRefused is a step the store said no to; it wrote nothing, or
	// only a part of the step.
	JournalRefused = "refused"
)

// JournalEntry records the progress of one step.
type JournalEntry struct {
	Seq      int       `json:"seq"`
	State    string    `json:"state"`
	ResultID string    `json:"result_id,omitempty"`
	At       time.Time `json:"at"`
}

// Journal keeps batch progress across restarts.
type Journal interface {
	Load(ctx context.Context, batchID string) (map[int]JournalEntry, error)
	Save(ctx context.Context, batchID string, e JournalEntry) error
}

// BatchResult reports a batch run.
type BatchResult struct {
	BatchID     string   `json:"batch_id"`
	Done        int      `json:"done"`
	Resumed     int      `json:"already_done"`
	Compensated int      `json:"compensated"`
	FailedSeq   int      `json:"failed_step,omitempty"`
	Error       string   `json:"error,omitempty"`
	Status      Status   `json:"status"`
	Reasons     []string `json:"reasons,omitempty"`
	// Incomplete is true when a step could not be reversed.
	Incomplete bool `json:"incomplete,omitempty"`
}

// ErrBatchStopped means a store call failed; run the batch again to resume.
var ErrBatchStopped = errors.New("a step was not confirmed; run the recovery again to continue from the last confirmed step")

// ErrStoreRefused means the store said no to a step. The same request gets
// the same answer, so nothing is left to resume and every step is reversed.
var ErrStoreRefused = errors.New("a step was refused, so every step was reversed")

// stepRef names what a step writes, for people.
func stepRef(s BatchStep) string {
	if s.ID == "" {
		return "a new " + singular(s.Object)
	}
	return s.Object + "/" + s.ID
}

// unfinished reports steps that are written, or may be.
func unfinished(entries map[int]JournalEntry) bool {
	for _, e := range entries {
		if e.State == JournalStarted || e.State == JournalDone || e.State == JournalRefused {
			return true
		}
	}
	return false
}

func idemKey(batchID string, seq int) string { return fmt.Sprintf("kestiro-%s-%d", batchID, seq) }

// createAttempt tells a connector's Create whether an earlier attempt with
// the same idempotency key can exist, so it looks for a copy only when one
// can (a lookup can mean reading many pages of a busy store).
type createAttempt struct {
	// first is true when the journal proves no earlier attempt was sent.
	first bool
	// since is when the earliest earlier attempt started.
	since time.Time
}

type createAttemptKey struct{}

func withCreateAttempt(ctx context.Context, a createAttempt) context.Context {
	return context.WithValue(ctx, createAttemptKey{}, a)
}

// createAttemptFrom reports what RunBatch or CompensateBatch knows about
// earlier attempts. ok is false for direct calls, which must look up.
func createAttemptFrom(ctx context.Context) (createAttempt, bool) {
	a, ok := ctx.Value(createAttemptKey{}).(createAttempt)
	return a, ok
}

// removal says what an object that is removed is.
type removal int

const (
	// removeAgents is an object the agent made.
	removeAgents removal = iota
	// removeOwnCopy is one this recovery made itself, which nobody has
	// used: it is removed for good. In the bin it would keep its SKU, and
	// the next try could not put the object back.
	removeOwnCopy
	// removeToBin is one this recovery took out of the bin, and that goes
	// back there as it was.
	removeToBin
)

type removalKey struct{}

func removalFrom(ctx context.Context) removal {
	r, _ := ctx.Value(removalKey{}).(removal)
	return r
}

// createLookupMargin widens a lookup window for clock differences between
// this machine and the store, and for stores that read dates in their own
// time zone (UTC-12 to UTC+14).
const createLookupMargin = 26 * time.Hour

// RunBatch applies steps in order, skipping steps the journal already
// confirms. Every call carries a per-step idempotency key, so a step that
// was sent but not confirmed is safe to send again.
func RunBatch(ctx context.Context, api StoreAPI, j Journal, batchID string, steps []BatchStep) (*BatchResult, error) {
	entries, err := j.Load(ctx, batchID)
	if err != nil {
		return nil, err
	}
	sorted := append([]BatchStep(nil), steps...)
	sort.SliceStable(sorted, func(a, b int) bool { return sorted[a].Seq < sorted[b].Seq })
	res := &BatchResult{BatchID: batchID, Status: StatusApplied}
	for _, s := range sorted {
		if e, ok := entries[s.Seq]; ok && e.State == JournalDone {
			res.Resumed++
			continue
		}
		// A step that was started before keeps its first start time, so a
		// create that was sent then is still found after several resumes.
		started := time.Now().UTC()
		attempt := createAttempt{first: true}
		if e, ok := entries[s.Seq]; ok && e.State == JournalStarted {
			attempt = createAttempt{since: e.At}
			if !e.At.IsZero() {
				started = e.At
			}
		}
		if err := j.Save(ctx, batchID, JournalEntry{Seq: s.Seq, State: JournalStarted, At: started}); err != nil {
			return nil, err
		}
		key := idemKey(batchID, s.Seq)
		var resultID string
		switch s.Op {
		case BatchUpdate:
			err = api.Put(ctx, s.Object, s.ID, renumber(steps, entries, s), key)
		case BatchCreate:
			resultID, err = api.Create(withCreateAttempt(ctx, attempt), s.Object, renumber(steps, entries, s), key)
		case BatchDelete:
			var exists bool
			_, exists, err = api.Get(ctx, s.Object, s.ID)
			if err == nil && exists {
				err = api.Delete(ctx, s.Object, s.ID, key)
			}
		default:
			err = fmt.Errorf("unknown store operation %q", s.Op)
		}
		if err != nil {
			res.FailedSeq, res.Error, res.Status = s.Seq, err.Error(), StatusFailed
			if refusal(err) {
				if jerr := j.Save(ctx, batchID, JournalEntry{Seq: s.Seq, State: JournalRefused, At: started}); jerr != nil {
					return nil, jerr
				}
				return res, fmt.Errorf("%w (%s: %v)", ErrStoreRefused, stepRef(s), err)
			}
			return res, fmt.Errorf("%w (%s: %v)", ErrBatchStopped, stepRef(s), err)
		}
		done := JournalEntry{Seq: s.Seq, State: JournalDone, ResultID: resultID, At: time.Now().UTC()}
		if err := j.Save(ctx, batchID, done); err != nil {
			return nil, err
		}
		entries[s.Seq] = done
		res.Done++
	}
	return res, nil
}

// CompensateBatch reverses every started or confirmed step, newest first:
// updates get their previous fields back, created objects are deleted,
// deleted objects that are really gone are created again from their
// previous state. A create that was sent but never confirmed has no known
// id, so it is listed in Reasons for a person to check instead of guessed.
// So is a step the store refuses to reverse; the others are still reversed.
func CompensateBatch(ctx context.Context, api StoreAPI, j Journal, batchID string, steps []BatchStep) (*BatchResult, error) {
	entries, err := j.Load(ctx, batchID)
	if err != nil {
		return nil, err
	}
	sorted := append([]BatchStep(nil), steps...)
	sort.SliceStable(sorted, func(a, b int) bool { return sorted[a].Seq > sorted[b].Seq })
	res := &BatchResult{BatchID: batchID, Status: StatusFailed}
	for _, s := range sorted {
		e, ok := entries[s.Seq]
		if !ok || (e.State != JournalDone && e.State != JournalStarted && e.State != JournalRefused) {
			continue
		}
		refused := e.State == JournalRefused
		key := idemKey(batchID, s.Seq) + "-undo"
		switch s.Op {
		case BatchUpdate:
			if refused {
				// Mostly nothing was written, so there is nothing to reverse.
				var row Row
				var exists bool
				if row, exists, err = api.Get(ctx, s.Object, s.ID); err == nil && (!exists || holds(row, s.Before)) {
					break
				}
			}
			if err == nil {
				err = api.Put(ctx, s.Object, s.ID, s.Before, key)
			}
		case BatchCreate:
			if e.ResultID == "" && !refused {
				res.Incomplete = true
				res.Reasons = append(res.Reasons, fmt.Sprintf("Step %d: the store may have created a new %s that was never confirmed; check for it and remove it if it exists.", s.Seq, s.Object))
			}
			if e.ResultID != "" {
				var exists bool
				_, exists, err = api.Get(ctx, s.Object, e.ResultID)
				if err == nil && exists {
					how := removeOwnCopy
					if e.ResultID == s.ID {
						how = removeToBin
					}
					err = api.Delete(context.WithValue(ctx, removalKey{}, how), s.Object, e.ResultID, key)
				}
			}
		case BatchDelete:
			// A delete that was sent but never confirmed may not have
			// happened; creating the object again would duplicate it.
			var exists bool
			_, exists, err = api.Get(ctx, s.Object, s.ID)
			if err == nil && !exists {
				// An earlier attempt of this undo can only follow the step.
				var id string
				back := s.Before.Clone()
				back["id"] = s.ID // a variation names its product here
				id, err = api.Create(withCreateAttempt(ctx, createAttempt{since: e.At}), s.Object, back, key)
				if err == nil && id != s.ID {
					e.ResultID = id
					res.Reasons = append(res.Reasons, fmt.Sprintf("%s came back as %s/%s: the store gives a new number.", stepRef(s), s.Object, id))
				}
			}
		}
		if err != nil && refusal(err) {
			res.Reasons = append(res.Reasons, fmt.Sprintf("%s could not be put back to how it was: %v. Check it in the store.", stepRef(s), err))
			res.Incomplete = true
			err = nil
		} else if err == nil && !refused {
			res.Compensated++
		}
		if err != nil {
			res.FailedSeq, res.Error = s.Seq, err.Error()
			return res, fmt.Errorf("reverse %s: %w", stepRef(s), err)
		}
		if err := j.Save(ctx, batchID, JournalEntry{Seq: s.Seq, State: JournalCompensated, ResultID: e.ResultID, At: time.Now().UTC()}); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// holds reports whether a row has the given fields.
func holds(row, fields Row) bool {
	for f, v := range fields {
		if !storeReadOnly[f] && !storeSame(row[f], v) {
			return false
		}
	}
	return true
}

// ApplyStore runs a store recovery: batch, then verify; when verify reports
// problems, or the store refuses a step, every confirmed step is
// compensated and the recovery is failed.
func ApplyStore(ctx context.Context, api StoreAPI, j Journal, batchID string, steps []BatchStep, verify func(context.Context) []string) (*BatchResult, error) {
	reverse := func(res *BatchResult, reasons []string, cause error) (*BatchResult, error) {
		comp, cerr := CompensateBatch(ctx, api, j, batchID, steps)
		res.Status, res.Reasons = StatusFailed, reasons
		if comp != nil {
			res.Compensated, res.Incomplete = comp.Compensated, comp.Incomplete
			res.Reasons = append(res.Reasons, comp.Reasons...)
		}
		if cerr != nil {
			return res, cerr
		}
		return res, cause
	}
	res, err := RunBatch(ctx, api, j, batchID, steps)
	if errors.Is(err, ErrStoreRefused) {
		what := ""
		for _, s := range steps {
			if s.Seq == res.FailedSeq {
				what = stepRef(s) + ": "
			}
		}
		return reverse(res, []string{what + res.Error}, ErrStoreRefused)
	}
	if err != nil {
		return res, err
	}
	if verify == nil {
		res.Status = StatusVerified
		return res, nil
	}
	if reasons := verify(ctx); len(reasons) > 0 {
		return reverse(res, reasons, ErrVerifyFailed)
	}
	res.Status = StatusVerified
	return res, nil
}
