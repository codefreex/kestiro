// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package desk

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// A try is one send that is on its way, or that ended without a clear
// answer. Such a report may have arrived, so it counts against the daily
// limit like one that was sent (DSK-005).

// sendTime is longer than any send takes. An older try whose end nobody
// wrote down was cut off.
const sendTime = 5 * time.Minute

// maybeSent marks a failure after which the other side may hold the report.
type maybeSent struct{ error }

func (e maybeSent) Unwrap() error { return e.error }

// MaybeSent marks err as a failure that came after everything was handed
// over. A Mailer uses it when the server's last answer is missing.
func MaybeSent(err error) error {
	if err == nil {
		return nil
	}
	return maybeSent{err}
}

func mayHaveArrived(err error) bool {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.Status >= http.StatusInternalServerError
	}
	var ms maybeSent
	return errors.As(err, &ms)
}

// sendError is a failed send in the words the person reads.
type sendError struct {
	note string
	err  error
}

func (e *sendError) Error() string { return e.note }
func (e *sendError) Unwrap() error { return e.err }

// watchLeaving tells after a failed request whether it can have left this
// computer. It cannot when no connection was made for it.
func watchLeaving(ctx context.Context) (context.Context, func() bool) {
	var asked, got atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn: func(string) { asked.Store(true) },
		GotConn: func(httptrace.GotConnInfo) { got.Store(true) },
	})
	return ctx, func() bool { return got.Load() || !asked.Load() }
}

// startTry writes down that a report is about to go out.
func (s *Service) startTry(ctx context.Context, r *Report, at time.Time) (string, error) {
	id := core.NewID("try")
	if _, err := s.db.ExecContext(ctx, `INSERT INTO desk_tries(id,report_id,platform,at) VALUES(?,?,?,?)`, id, r.ID, string(r.Platform), fmtTime(at)); err != nil {
		return "", fmt.Errorf("write down the send: %w", err)
	}
	return id, nil
}

// endTry writes down how a try ended. One without a clear answer is kept.
func (s *Service) endTry(ctx context.Context, id string, unclear bool) {
	if id == "" {
		return
	}
	q := `DELETE FROM desk_tries WHERE id=?`
	if unclear {
		q = `UPDATE desk_tries SET ended=1 WHERE id=?`
	}
	if _, err := s.db.ExecContext(ctx, q, id); err != nil {
		s.logf("the end of a send could not be written down, so it counts against the daily limit: %v", err)
	}
}

// openTry returns the send of a report whose end nobody wrote down yet.
func (s *Service) openTry(ctx context.Context, report string) (id string, at time.Time, err error) {
	var t string
	err = s.db.QueryRowContext(ctx, `SELECT id,at FROM desk_tries WHERE report_id=? AND ended=0 ORDER BY at DESC LIMIT 1`, report).Scan(&id, &t)
	if errors.Is(err, sql.ErrNoRows) {
		return "", at, nil
	}
	if err != nil {
		return "", at, fmt.Errorf("read the sends: %w", err)
	}
	return id, parseTime(t), nil
}

// unclearTries counts the sends since a time that may have arrived.
func (s *Service) unclearTries(ctx context.Context, p Platform, since time.Time) (n int, err error) {
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM desk_tries WHERE platform=? AND at>?`, string(p), fmtTime(since)).Scan(&n); err != nil {
		return 0, fmt.Errorf("count the sends without an answer: %w", err)
	}
	return n, nil
}
