// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/missions"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/shield"
	"github.com/codefreex/kestiro/pkg/watchers"

	// The tables the sources read belong to these packages.
	_ "github.com/codefreex/kestiro/pkg/canary"
	_ "github.com/codefreex/kestiro/pkg/guard/killswitch"
	_ "github.com/codefreex/kestiro/pkg/incident"
	_ "github.com/codefreex/kestiro/pkg/rewind"
	_ "github.com/codefreex/kestiro/pkg/ti"
)

const (
	// tooOld is the age from which a row is history, not news: a Kestiro
	// that was off for a month does not send a month of alerts.
	tooOld = 24 * time.Hour
	// fresh is how far back a source starts the first time it is read.
	fresh = 10 * time.Minute
	batch = 200
	// attackEvery is the shortest time between two messages about the same
	// kind of attack. The path of a request is chosen by the attacker, so a
	// scan must not be able to flood a channel.
	attackEvery = 15 * time.Minute
)

// source reads one table in the order rows were added.
type source struct {
	name  string
	table string
	// at is the column with the time of a row.
	at   string
	read func(ctx context.Context, h *Hub, after int64) (last int64, err error)
}

var sources = []source{
	{"findings", "finding_events", "at", (*reader)(nil).findings},
	{"advisories", "ti_alerts", "created_at", (*reader)(nil).advisories},
	{"attacks", "shield_events", "at", (*reader)(nil).attacks},
	{"tripwires", "canary_triggers", "at", (*reader)(nil).tripwires},
	{"incidents", "incidents", "created_at", (*reader)(nil).incidents},
	{"stops", "guard_kill_audit", "at", (*reader)(nil).stops},
	{"budgets", "budget_alerts", "at", (*reader)(nil).budgets},
	{"holds", "approvals", "created_at", (*reader)(nil).holds},
	{"recoveries", "rewind_store_recoveries", "created_at", (*reader)(nil).recoveries},
}

func cursorName(s source) string { return "tail:" + s.name }

// Prime starts every source at the present. It is called when a person adds
// the first channel, so what happened before does not arrive as a flood.
func (h *Hub) Prime(ctx context.Context) error {
	h.init()
	for _, s := range sources {
		if _, ok, err := h.Channels.Mark(ctx, cursorName(s)); err != nil || ok {
			if err != nil {
				return err
			}
			continue
		}
		if err := h.start(ctx, s, h.now()); err != nil {
			return err
		}
	}
	return nil
}

// start puts the cursor of a source after everything older than t.
func (h *Hub) start(ctx context.Context, s source, t time.Time) error {
	var last int64
	if err := h.DB.QueryRowContext(ctx, `SELECT COALESCE(MAX(rowid),0) FROM `+s.table+` WHERE `+s.at+`<=?`, t.UTC().Format(time.RFC3339Nano)).Scan(&last); err != nil {
		return err
	}
	return h.Channels.SetMark(ctx, cursorName(s), strconv.FormatInt(last, 10))
}

func (h *Hub) tail(ctx context.Context, s source) error {
	c := h.cursors[s.name]
	if c == nil {
		v, ok, err := h.Channels.Mark(ctx, cursorName(s))
		if err != nil {
			return err
		}
		if !ok {
			if err := h.start(ctx, s, h.now().Add(-fresh)); err != nil {
				return err
			}
			if v, _, err = h.Channels.Mark(ctx, cursorName(s)); err != nil {
				return err
			}
		}
		c = &cursor{at: h.now()}
		c.last, _ = strconv.ParseInt(v, 10, 64)
		c.saved = c.last
		h.cursors[s.name] = c
	}
	last, err := s.read(ctx, h, c.last)
	c.last = max(c.last, last)
	return err
}

// cursorEvery is how often the cursors are written down.
const cursorEvery = 5 * time.Second

// saveCursors writes down how far each source was read.
func (h *Hub) saveCursors(ctx context.Context, all bool) error {
	var errs []error
	for _, s := range sources {
		c := h.cursors[s.name]
		if c == nil || c.last == c.saved {
			continue
		}
		// Attacks are counted, so a row read twice would count twice.
		if !all && s.name != "attacks" && h.now().Sub(c.at) < cursorEvery {
			continue
		}
		if err := h.Channels.SetMark(ctx, cursorName(s), strconv.FormatInt(c.last, 10)); err != nil {
			errs = append(errs, err)
			continue
		}
		c.saved, c.at = c.last, h.now()
	}
	return errors.Join(errs...)
}

func (h *Hub) publish(ctx context.Context, key string, e notify.Event) error {
	_, err := h.center.Publish(ctx, key, e)
	return err
}

// page is the console page of a thing, or empty without a console.
func (h *Hub) page(ctx context.Context, path string) string {
	if b := h.base(ctx); b != "" {
		return b + path
	}
	return ""
}

func parseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t.UTC()
}

func (h *Hub) old(at time.Time) bool { return h.now().Sub(at) > tooOld }

// reader groups the functions that read one source each. It has no state.
type reader struct{}

type scanner func(dest ...any) error

// each runs fn for every row, collecting first so fn may use the database.
func each[T any](ctx context.Context, h *Hub, q string, args []any, scan func(scanner) (T, error)) ([]T, error) {
	rows, err := h.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		v, err := scan(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// findings: a new critical or high finding that is at least likely, or a
// finding whose proof was reproduced.
func (*reader) findings(ctx context.Context, h *Hub, after int64) (int64, error) {
	type row struct {
		id, seq                                       int64
		uid, at, kind, to, title, sev, label, project string
		file                                          string
		line                                          int
	}
	list, err := each(ctx, h, `SELECT e.id,e.at,e.kind,e.to_value,f.uid,f.seq,f.title,f.severity,f.label,f.file,f.start_line,COALESCE(p.name,'')
		FROM finding_events e JOIN findings f ON f.uid=e.finding_uid LEFT JOIN projects p ON p.id=f.project_id
		WHERE e.id>? ORDER BY e.id LIMIT ?`, []any{after, batch}, func(s scanner) (r row, err error) {
		return r, s(&r.id, &r.at, &r.kind, &r.to, &r.uid, &r.seq, &r.title, &r.sev, &r.label, &r.file, &r.line, &r.project)
	})
	last := after
	for _, r := range list {
		serious := r.sev == string(core.SevCritical) || r.sev == string(core.SevHigh)
		kind, key := "", ""
		switch {
		case r.kind == string(findings.EventCreated) && r.label != string(core.LabelLead):
			kind, key = notify.EventFindingCreated, "finding:"+r.uid
		case r.kind == string(findings.EventLabel) && r.to == string(core.LabelVerified):
			kind, key = notify.EventFindingVerified, "finding:"+r.uid+":confirmed"
		}
		if kind != "" && serious && !h.old(parseTime(r.at)) {
			title := "New: " + r.title
			if kind == notify.EventFindingVerified {
				title = "Confirmed: " + r.title
			}
			fields := []notify.Field{{Label: "State", Value: findings.LabelText(core.ProofLabel(r.label))}}
			if r.project != "" {
				fields = append(fields, notify.Field{Label: "Project", Value: r.project})
			}
			if r.file != "" {
				fields = append(fields, notify.Field{Label: "Where", Value: fmt.Sprintf("%s:%d", r.file, r.line)})
			}
			if err := h.publish(ctx, key, notify.Event{Type: kind, Time: parseTime(r.at), Title: title, Severity: core.Severity(r.sev), FindingSeq: r.seq,
				Fields: fields, Link: h.page(ctx, "/findings/"+notify.FindingLabel(r.seq)), Thread: "finding:" + r.uid}); err != nil {
				return last, err
			}
		}
		last = r.id
	}
	return last, err
}

// advisories: a dependency that needs a person now. "Act now" is urgent.
func (*reader) advisories(ctx context.Context, h *Hub, after int64) (int64, error) {
	type row struct {
		n                                                                 int64
		id, prio, project, advisory, eco, pkg, version, title, reason, at string
	}
	list, err := each(ctx, h, `SELECT rowid,id,priority,project,advisory,ecosystem,package,version,title,reason,created_at FROM ti_alerts WHERE rowid>? AND acked_at IS NULL ORDER BY rowid LIMIT ?`,
		[]any{after, batch}, func(s scanner) (r row, err error) {
			return r, s(&r.n, &r.id, &r.prio, &r.project, &r.advisory, &r.eco, &r.pkg, &r.version, &r.title, &r.reason, &r.at)
		})
	last := after
	for _, r := range list {
		if (r.prio == "P0" || r.prio == "P1") && !h.old(parseTime(r.at)) {
			e := AdvisoryEvent(r.id, r.prio, r.title, r.reason)
			e.Time = parseTime(r.at)
			e.Fields = []notify.Field{{Label: "Dependency", Value: r.pkg + " " + r.version + " (" + r.eco + ")"}, {Label: "Advisory", Value: r.advisory}, {Label: "Project", Value: r.project}}
			e.Link = h.page(ctx, "/coverage")
			if err := h.publish(ctx, KeyOf(e), e); err != nil {
				return last, err
			}
			if r.prio == "P0" {
				if err := watchers.Post(ctx, h.DB, watchers.Signal{Kind: watchers.TriggerAdvisoryExploited, SourceID: r.id, ProjectID: h.projectAt(ctx, r.project), At: h.now(),
					Detail: fmt.Sprintf("Advisory %s affects %s %s (%s) in %s. %s", r.advisory, r.pkg, r.version, r.eco, r.project, r.reason)}); err != nil {
					return last, err
				}
			}
		}
		last = r.n
	}
	return last, err
}

// projectAt is the id of the project in a folder, or empty.
func (h *Hub) projectAt(ctx context.Context, root string) (id string) {
	_ = h.DB.QueryRowContext(ctx, `SELECT id FROM projects WHERE root=?`, root).Scan(&id)
	return id
}

// AdvisoryEvent is the alert for an advisory that affects a dependency.
func AdvisoryEvent(id, priority, title, reason string) notify.Event {
	e := notify.Event{ID: id, Type: notify.EventAdvisoryUrgent, Title: title, Summary: reason, Severity: core.SevHigh, Thread: "advisory:" + id}
	if priority == "P0" {
		e.Title, e.Severity, e.Urgent = "Act now: "+title, core.SevCritical, true
	}
	return e
}

// KeyOf names an alert that a command sends itself. A source that finds the
// same thing in the database uses the same key, so it is sent once.
func KeyOf(e notify.Event) string {
	switch e.Type {
	case notify.EventAdvisoryUrgent:
		return "advisory:" + e.ID
	case notify.EventIncidentOpened, notify.EventIncidentClockStarted:
		return "incident:" + e.ID
	}
	if e.ID == "" {
		return e.Type + ":" + core.NewID("msg")
	}
	return e.Type + ":" + e.ID
}

// attackState is what was seen of one kind of attack since the last message.
type attackState struct {
	Told  time.Time     `json:"told"`
	Count int           `json:"count,omitempty"`
	First time.Time     `json:"first,omitzero"`
	Last  time.Time     `json:"last,omitzero"`
	Top   core.Severity `json:"top,omitempty"`
	Title string        `json:"title,omitempty"`
	Where string        `json:"where,omitempty"`
	From  []string      `json:"from,omitempty"`
}

// attacks: what runtime protection blocked, one message per kind of attack
// and quarter of an hour, with the number of requests.
func (*reader) attacks(ctx context.Context, h *Hub, after int64) (int64, error) {
	type row struct {
		id                                            int64
		at, cat, title, sev, action, host, path, addr string
	}
	list, err := each(ctx, h, `SELECT id,at,category,title,severity,action,host,path,client_ip FROM shield_events WHERE id>? ORDER BY id LIMIT 2000`,
		[]any{after}, func(s scanner) (r row, err error) {
			return r, s(&r.id, &r.at, &r.cat, &r.title, &r.sev, &r.action, &r.host, &r.path, &r.addr)
		})
	state := map[string]*attackState{}
	raw, _, merr := h.Channels.Mark(ctx, "attacks")
	if merr != nil {
		return after, merr
	}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &state)
	}
	last, changed := after, false
	for _, r := range list {
		last = r.id
		// Bots and limits are everyday; a tripwire has a source of its own.
		if r.action != shield.ActionBlocked || r.cat == string(shield.CatRate) || r.cat == string(shield.CatBot) || r.cat == string(shield.CatTripwire) || h.old(parseTime(r.at)) {
			continue
		}
		st := state[r.cat]
		if st == nil {
			st = &attackState{}
			state[r.cat] = st
		}
		if st.Count == 0 {
			st.First, st.Title, st.Where, st.From, st.Top = parseTime(r.at), r.title, r.host+r.path, nil, ""
		}
		st.Count++
		st.Last, changed = parseTime(r.at), true
		if core.Severity(r.sev).Rank() > st.Top.Rank() {
			st.Top = core.Severity(r.sev)
		}
		if r.addr != "" && len(st.From) < 50 && !contains(st.From, r.addr) {
			st.From = append(st.From, r.addr)
		}
	}
	now := h.now()
	for cat, st := range state {
		if st.Count == 0 {
			if now.Sub(st.Told) > 24*time.Hour {
				delete(state, cat)
				changed = true
			}
			continue
		}
		if now.Sub(st.Told) < attackEvery {
			continue
		}
		label := shield.Category(cat).Label()
		e := notify.Event{Type: notify.EventShieldAttackBlocked, Time: st.Last, Severity: st.Top, Title: "Attack blocked: " + label,
			Summary: st.Title, Link: h.page(ctx, "/runtime"),
			Fields: []notify.Field{{Label: "Where", Value: st.Where}, {Label: "Requests", Value: strconv.Itoa(st.Count)}}}
		if st.Count > 1 {
			e.Title = fmt.Sprintf("%d attacks blocked: %s", st.Count, label)
			e.Fields = append(e.Fields, notify.Field{Label: "Between", Value: st.First.Local().Format("15:04") + " and " + st.Last.Local().Format("15:04 MST")})
		}
		if n := len(st.From); n > 0 {
			from := strings.Join(st.From[:min(n, 3)], ", ")
			if n > 3 {
				from += fmt.Sprintf(" and %d more", n-3)
			}
			e.Fields = append(e.Fields, notify.Field{Label: "From", Value: from})
		}
		if err := h.publish(ctx, fmt.Sprintf("attack:%s:%d", cat, st.First.UnixMilli()), e); err != nil {
			return after, err
		}
		*st = attackState{Told: now}
		changed = true
	}
	if changed {
		b, _ := json.Marshal(state)
		if err := h.Channels.SetMark(ctx, "attacks", string(b)); err != nil {
			return after, err
		}
	}
	return last, err
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// tripwires: nobody has a reason to touch one, so it is always urgent.
func (*reader) tripwires(ctx context.Context, h *Hub, after int64) (int64, error) {
	type row struct {
		id                                int64
		cid, at, src, how, ip, name, kind string
	}
	list, err := each(ctx, h, `SELECT t.id,t.canary_id,t.at,t.source,t.how,t.client_ip,COALESCE(c.name,''),COALESCE(c.kind,'') FROM canary_triggers t LEFT JOIN canaries c ON c.id=t.canary_id
		WHERE t.id>? ORDER BY t.id LIMIT ?`, []any{after, batch}, func(s scanner) (r row, err error) {
		return r, s(&r.id, &r.cid, &r.at, &r.src, &r.how, &r.ip, &r.name, &r.kind)
	})
	last := after
	for _, r := range list {
		last = r.id
		at := parseTime(r.at)
		if h.old(at) {
			continue
		}
		e := notify.Event{Type: notify.EventCanaryTriggered, Time: at, Severity: core.SevCritical, Urgent: true, Title: "Tripwire touched: " + orElse(r.name, "decoy"),
			Summary: "Nothing in your systems uses this decoy, so whoever touched it was looking around. " + r.how,
			Fields:  []notify.Field{{Label: "Seen by", Value: r.src}}, Link: h.page(ctx, "/coverage")}
		if r.ip != "" {
			e.Fields = append(e.Fields, notify.Field{Label: "From", Value: r.ip})
		}
		// One message per tripwire and minute.
		if err := h.publish(ctx, fmt.Sprintf("tripwire:%s:%d", r.cid, at.Unix()/60), e); err != nil {
			return last, err
		}
	}
	return last, err
}

func orElse(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

func (*reader) incidents(ctx context.Context, h *Hub, after int64) (int64, error) {
	type row struct {
		n, seq                 int64
		id, title, sev, by, at string
	}
	list, err := each(ctx, h, `SELECT rowid,seq,id,title,severity,opened_by,created_at FROM incidents WHERE rowid>? ORDER BY rowid LIMIT ?`, []any{after, batch},
		func(s scanner) (r row, err error) { return r, s(&r.n, &r.seq, &r.id, &r.title, &r.sev, &r.by, &r.at) })
	last := after
	for _, r := range list {
		if at := parseTime(r.at); !h.old(at) {
			e := notify.Event{ID: r.id, Type: notify.EventIncidentOpened, Time: at, Severity: core.Severity(r.sev), Urgent: true,
				Title: fmt.Sprintf("Incident INC-%d opened: %s", r.seq, r.title), Fields: []notify.Field{{Label: "Opened by", Value: r.by}},
				Link: h.page(ctx, "/incidents/"+r.id), Thread: "incident:" + r.id}
			if err := h.publish(ctx, KeyOf(e), e); err != nil {
				return last, err
			}
			if err := watchers.Post(ctx, h.DB, watchers.Signal{Kind: watchers.TriggerIncident, SourceID: r.id, At: h.now(),
				Detail: fmt.Sprintf("Incident INC-%d (%s) was opened by %s: %s", r.seq, notify.SeverityText(core.Severity(r.sev)), r.by, r.title)}); err != nil {
				return last, err
			}
		}
		last = r.n
	}
	return last, err
}

func (*reader) stops(ctx context.Context, h *Hub, after int64) (int64, error) {
	type row struct {
		id                                    int64
		scope, target, action, reason, by, at string
	}
	list, err := each(ctx, h, `SELECT id,scope,target,action,reason,actor,at FROM guard_kill_audit WHERE id>? ORDER BY id LIMIT ?`, []any{after, batch},
		func(s scanner) (r row, err error) {
			return r, s(&r.id, &r.scope, &r.target, &r.action, &r.reason, &r.by, &r.at)
		})
	last := after
	for _, r := range list {
		last = r.id
		if h.old(parseTime(r.at)) {
			continue
		}
		who := "All agents"
		switch r.scope {
		case "team":
			who = "The agents of team " + r.target
		case "agent":
			who = "Agent " + r.target
		}
		verb := map[bool]string{true: " stopped by ", false: " allowed to work again by "}[r.action == "stop"]
		if err := h.publish(ctx, fmt.Sprintf("stop:%d", r.id), notify.Event{Type: notify.EventGuardKillSwitch, Time: parseTime(r.at), Severity: core.SevHigh, Urgent: r.action == "stop",
			Title: who + verb + orElse(r.by, "someone"), Summary: r.reason, Link: h.page(ctx, "/agents")}); err != nil {
			return last, err
		}
	}
	return last, err
}

// budgets: 80% and 100% of a daily, monthly or team limit. The limit of one
// command is told to the person who runs it.
func (*reader) budgets(ctx context.Context, h *Hub, after int64) (int64, error) {
	type row struct {
		n                     int64
		kind, key, period, at string
		ratio                 float64
	}
	list, err := each(ctx, h, `SELECT rowid,scope_kind,scope_key,period,at,ratio FROM budget_alerts WHERE rowid>? ORDER BY rowid LIMIT ?`, []any{after, batch},
		func(s scanner) (r row, err error) { return r, s(&r.n, &r.kind, &r.key, &r.period, &r.at, &r.ratio) })
	last := after
	for _, r := range list {
		reached := strings.HasSuffix(r.key, budget.ReachedSuffix)
		// A cap that is used up has a row of its own; its 80% is not news then.
		if at := parseTime(r.at); r.kind != string(budget.WindowJob) && !h.old(at) && (reached || r.ratio < 1) {
			team := ""
			if budget.Window(r.kind) == budget.WindowTeam {
				team = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSuffix(r.key, budget.ReachedSuffix), "team:"), ":"+r.period)
			}
			label := budget.Window(r.kind).Label(team)
			e := notify.Event{Type: notify.EventBudgetWarning, Time: at, Severity: core.SevMedium, Title: fmt.Sprintf("%.0f%% of %s is used", r.ratio*100, label),
				Summary: "Kestiro stops asking models before the limit is passed. Raise the limit if you want the work to go on.", Link: h.page(ctx, "/settings?section=budget")}
			if reached {
				e.Type, e.Severity = notify.EventBudgetReached, core.SevHigh
				e.Title = "Limit reached: " + label
				e.Summary = "Kestiro asks no model until the limit is raised or the period ends. Guard, runtime protection and scans without a model go on."
			}
			if err := h.publish(ctx, "budget:"+r.kind+":"+r.key+":"+r.period, e); err != nil {
				return last, err
			}
		}
		last = r.n
	}
	return last, err
}

// holds starts jobs that wait for an action Guard holds. The people are told
// by the approvals alerts. Holds of scheduled jobs start nothing, so a job
// cannot start itself.
func (*reader) holds(ctx context.Context, h *Hub, after int64) (int64, error) {
	type row struct {
		n                              int64
		id, src, what, target, who, at string
	}
	list, err := each(ctx, h, `SELECT rowid,id,source,what,target,requester,created_at FROM approvals WHERE rowid>? ORDER BY rowid LIMIT ?`, []any{after, batch},
		func(s scanner) (r row, err error) {
			return r, s(&r.n, &r.id, &r.src, &r.what, &r.target, &r.who, &r.at)
		})
	last := after
	for _, r := range list {
		// What Kestiro's own threads do starts no job: a job whose call is held
		// would start itself again and again.
		own := r.who == missions.AgentName || strings.HasPrefix(r.who, watchers.AgentPrefix)
		if r.src == "guard" && !own && !h.old(parseTime(r.at)) {
			if err := watchers.Post(ctx, h.DB, watchers.Signal{Kind: watchers.TriggerGuardHold, SourceID: r.id, At: h.now(),
				Detail: fmt.Sprintf("Guard holds an action of %s until a person answers: %s. It affects %s.", r.who, r.what, r.target)}); err != nil {
				return last, err
			}
		}
		last = r.n
	}
	return last, err
}

// recoveries: a recovery that did not work. A row changes its state while
// the recovery runs, so the cursor stays at the oldest unfinished one.
func (*reader) recoveries(ctx context.Context, h *Hub, after int64) (int64, error) {
	type row struct {
		n                               int64
		id, source, status, reasons, at string
	}
	list, err := each(ctx, h, `SELECT rowid,id,source,status,COALESCE(reasons,''),updated_at FROM rewind_store_recoveries WHERE rowid>? ORDER BY rowid LIMIT ?`, []any{after, batch},
		func(s scanner) (r row, err error) { return r, s(&r.n, &r.id, &r.source, &r.status, &r.reasons, &r.at) })
	last, open := after, false
	for _, r := range list {
		at := parseTime(r.at)
		switch {
		case r.status == "failed":
			if !h.old(at) {
				if err := h.RestoreFailed(ctx, r.id, "Recovery of "+r.source+" failed", strings.Trim(r.reasons, `[]"`)); err != nil {
					return last, err
				}
			}
		case !finishedRecovery(r.status) && !h.old(at):
			open = true
		}
		if !open {
			last = r.n
		}
	}
	return last, err
}

func finishedRecovery(status string) bool {
	switch status {
	case "applied", "undone", "failed", "verified", "done", "canceled":
		return true
	}
	return false
}

// RestoreFailed tells people that a restore, or a check that a backup can be
// restored, did not work, and starts the jobs that wait for it. id names the
// check: the same id is told once.
func (h *Hub) RestoreFailed(ctx context.Context, id, title, detail string) error {
	h.init()
	if err := h.publish(ctx, "restore:"+id, notify.Event{Type: notify.EventRestoreFailed, Time: h.now(), Severity: core.SevHigh, Urgent: true,
		Title: title, Summary: detail, Link: h.page(ctx, "/recovery"), Thread: "restore:" + id}); err != nil {
		return err
	}
	return watchers.Post(ctx, h.DB, watchers.Signal{Kind: watchers.TriggerRestoreFailed, SourceID: id, At: h.now(), Detail: title + ". " + detail})
}
