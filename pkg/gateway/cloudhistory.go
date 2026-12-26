// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Sessions and agents for Kestiro Cloud. What is sent follows the sharing
// settings of this computer (CloudSharing). Everything was masked when it
// was recorded and is masked again here.

const (
	uploadSteps    = 1000            // steps in one upload
	uploadSessions = 50              // sessions in one upload
	uploadText     = 7000            // characters of arguments or result kept
	agentsEvery    = 5 * time.Minute // agents are reported at least this often
	planPause      = time.Hour       // wait after the plan said no
)

func (w *CloudWorker) sendHistory(ctx context.Context) {
	var pauseUntil, agentsAt time.Time
	var agents string
	t := time.NewTicker(w.History)
	defer t.Stop()
	for {
		share, err := LoadSharing(w.Home)
		w.note("sharing", err)
		if share.History {
			if list, err := w.agents(ctx); err == nil && len(list) > 0 {
				b, _ := json.Marshal(list)
				if string(b) != agents || time.Since(agentsAt) > agentsEvery {
					if _, err := w.Link.Client.ReportAgents(ctx, list); err == nil {
						agents, agentsAt = string(b), time.Now()
					} else if ctx.Err() == nil {
						w.note("agents", fmt.Errorf("the agents on this computer could not be sent to Kestiro Cloud: %w", err))
					}
				}
			}
			if time.Now().After(pauseUntil) {
				_, err := w.UploadHistory(ctx, share)
				switch {
				case ctx.Err() != nil:
					return
				case cloudclient.IsCode(err, "plan_limit_reached"):
					pauseUntil = time.Now().Add(planPause)
					w.note("history", errors.New("your plan does not keep session history in Kestiro Cloud; sessions are still recorded on this computer"))
				case err != nil:
					pauseUntil = time.Now().Add(6 * w.History)
					w.note("history", fmt.Errorf("session history could not be sent to Kestiro Cloud: %w (it is kept here and sent later)", err))
				default:
					w.note("history", nil)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// agentKind maps where a session came from to the kinds Cloud shows.
func agentKind(source string) string {
	switch source {
	case "hooks":
		return "coding_tool"
	case "sdk":
		return "sdk"
	case "gateway", "run":
		return "mcp_client"
	}
	return "other"
}

// agents lists the agents seen on this computer in the last 30 days.
func (w *CloudWorker) agents(ctx context.Context) ([]cloudclient.AgentReport, error) {
	rows, err := w.DB.QueryContext(ctx, `SELECT agent, MAX(team), MAX(source) FROM guard_sessions WHERE agent<>'' AND source<>'autonomy' AND started_at>?
		GROUP BY lower(agent) ORDER BY lower(agent) LIMIT 500`, time.Now().UTC().AddDate(0, 0, -30).Format(cloudTime))
	if err != nil {
		return nil, fmt.Errorf("list agents: %w", err)
	}
	defer rows.Close()
	var out []cloudclient.AgentReport
	for rows.Next() {
		var a cloudclient.AgentReport
		var source string
		if err := rows.Scan(&a.Name, &a.Team, &source); err != nil {
			return nil, err
		}
		a.Kind = agentKind(source)
		out = append(out, a)
	}
	return out, rows.Err()
}

// UploadHistory sends every step Cloud does not have yet and returns how
// many it sent.
func (w *CloudWorker) UploadHistory(ctx context.Context, share CloudSharing) (int, error) {
	if err := w.fill(); err != nil {
		return 0, err
	}
	total := 0
	for ctx.Err() == nil {
		batch, upto, n, err := w.nextUpload(ctx, share)
		if err != nil || len(batch) == 0 {
			return total, err
		}
		uctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		_, err = w.Link.Client.UploadSessions(uctx, batch)
		cancel()
		if err != nil {
			return total, err
		}
		for id, u := range upto {
			if _, err := w.DB.ExecContext(ctx, `INSERT INTO cloud_uploads(session_id,seq,ended) VALUES(?,?,?)
				ON CONFLICT(session_id) DO UPDATE SET seq=excluded.seq, ended=excluded.ended`, id, u.seq, u.ended); err != nil {
				return total, fmt.Errorf("remember what was sent: %w", err)
			}
		}
		total += n
	}
	return total, ctx.Err()
}

type uploaded struct {
	seq   int64
	ended bool
}

// nextUpload builds one upload: the oldest sessions with new steps or a new
// end. Sessions of the last 30 days count, so linking a computer does not
// send years of history.
func (w *CloudWorker) nextUpload(ctx context.Context, share CloudSharing) ([]cloudclient.SessionUpload, map[string]uploaded, int, error) {
	rows, err := w.DB.QueryContext(ctx, `SELECT s.id, COALESCE(u.seq, 0) FROM guard_sessions s LEFT JOIN cloud_uploads u ON u.session_id=s.id
		WHERE s.head_seq>0 AND s.started_at>? AND (s.head_seq>COALESCE(u.seq,0) OR (s.ended_at IS NOT NULL AND COALESCE(u.ended,0)=0))
		ORDER BY s.started_at LIMIT ?`, time.Now().UTC().AddDate(0, 0, -30).Format(cloudTime), uploadSessions)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("find new steps: %w", err)
	}
	type todo struct {
		id    string
		after int64
	}
	var list []todo
	for rows.Next() {
		var t todo
		if err := rows.Scan(&t.id, &t.after); err != nil {
			rows.Close()
			return nil, nil, 0, err
		}
		list = append(list, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, 0, err
	}
	var out []cloudclient.SessionUpload
	upto := map[string]uploaded{}
	n := 0
	for _, t := range list {
		if n >= uploadSteps {
			break
		}
		s, err := w.Recorder.Session(ctx, t.id)
		if err != nil {
			return nil, nil, 0, err
		}
		recs, err := w.Recorder.RecordsFrom(ctx, t.id, t.after, uploadSteps-n)
		if err != nil {
			return nil, nil, 0, err
		}
		last := t.after
		up := cloudclient.SessionUpload{ID: s.ID, Agent: s.Agent, StartedAt: s.StartedAt, EndedAt: s.EndedAt, HashHead: s.HeadHash,
			Steps: make([]cloudclient.SessionStep, 0, len(recs))}
		if up.DecisionCounts, up.CostUSD, err = w.sessionTotals(ctx, t.id); err != nil {
			return nil, nil, 0, err
		}
		for _, r := range recs {
			up.Steps = append(up.Steps, uploadStep(r, share.Content))
			last = r.Seq
		}
		out = append(out, up)
		upto[t.id] = uploaded{seq: last, ended: s.EndedAt != nil && last >= s.HeadSeq}
		n += len(recs)
	}
	return out, upto, n, nil
}

func (w *CloudWorker) sessionTotals(ctx context.Context, id string) (map[string]int, float64, error) {
	rows, err := w.DB.QueryContext(ctx, `SELECT decision, COUNT(*), SUM(CAST(cost_usd AS REAL)) FROM guard_records WHERE session_id=? AND kind='call' GROUP BY decision`, id)
	if err != nil {
		return nil, 0, fmt.Errorf("count decisions: %w", err)
	}
	defer rows.Close()
	counts, cost := map[string]int{}, 0.0
	for rows.Next() {
		var d string
		var n int
		var c float64
		if err := rows.Scan(&d, &n, &c); err != nil {
			return nil, 0, err
		}
		if d == "" {
			d = "allow"
		}
		counts[d] += n
		cost += c
	}
	return counts, cost, rows.Err()
}

func uploadStep(r recorder.Record, content bool) cloudclient.SessionStep {
	st := cloudclient.SessionStep{Seq: int(r.Seq), Kind: r.Kind, At: r.Time, Server: r.Server, Tool: r.Tool, Decision: r.Decision,
		RuleID: r.RuleID, LatencyMS: int((r.LatencyUS + 500) / 1000), PrevHash: r.PrevHash, Hash: r.Hash}
	switch r.Kind {
	case recorder.KindCall, recorder.KindDecision, recorder.KindResult, recorder.KindModel:
	default:
		st.Kind = recorder.KindEvent
	}
	link := recorder.LinkOf(r)
	if link.CallSeq > 0 {
		n := int(link.CallSeq)
		st.CallSeq = &n
	}
	if !content {
		return st
	}
	// The reason can quote what the tool was given.
	st.Reason, st.Args, st.Result = cut(redact.String(r.Reason), 900), uploadJSON(r.Args), uploadJSON(r.Result)
	if len(link.Changes) > 0 {
		if b, err := json.Marshal(link.Changes); err == nil && len(b) < 60<<10 {
			st.Changes = b
		}
	}
	return st
}

func uploadJSON(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	return cut(redact.String(string(raw)), uploadText)
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n] + "..."
}
