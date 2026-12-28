// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/store"
	"go.yaml.in/yaml/v3"
)

// Store capture and recovery (REC-003 with 08 B1 and B2 for stores).
//
// A store has no change stream Kestiro can read, so its history is built
// from three inputs, all kept sealed in Kestiro's own database on the
// customer's machine:
//   - writes an agent makes through Kestiro (the gateway or the SDK) are
//     recorded with the agent's session (RecordAgentWrite);
//   - signed webhooks from the store record everyone else's changes
//     (WebhookHandler);
//   - periodic snapshots catch anything a webhook missed (Snapshot).
//
// A store recovery is planned with the same rules as a database recovery
// and runs as the resumable, idempotent batch of batch.go.

func init() {
	store.Register("rewind", 2, `
CREATE TABLE rewind_store_sources(
	name TEXT PRIMARY KEY,
	kind TEXT NOT NULL,
	url TEXT NOT NULL,
	creds_sealed TEXT NOT NULL,
	env TEXT NOT NULL DEFAULT 'production',
	currency TEXT NOT NULL DEFAULT 'USD',
	retention_days INTEGER NOT NULL DEFAULT 30,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE rewind_store_rows(
	source TEXT NOT NULL,
	object TEXT NOT NULL,
	object_id TEXT NOT NULL,
	data_sealed TEXT NOT NULL,
	hash TEXT NOT NULL,
	seen_at TEXT NOT NULL,
	PRIMARY KEY(source, object, object_id)
);
CREATE TABLE rewind_store_changes(
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	source TEXT NOT NULL,
	object TEXT NOT NULL,
	object_id TEXT NOT NULL,
	op TEXT NOT NULL,
	before_sealed TEXT,
	after_sealed TEXT,
	after_hash TEXT NOT NULL DEFAULT '',
	session_id TEXT,
	actor TEXT NOT NULL,
	committed_at TEXT NOT NULL
);
CREATE INDEX rewind_store_changes_session ON rewind_store_changes(source, session_id);
CREATE INDEX rewind_store_changes_row ON rewind_store_changes(source, object, object_id, id);
CREATE INDEX rewind_store_changes_time ON rewind_store_changes(source, committed_at);
CREATE TABLE rewind_store_recoveries(
	id TEXT PRIMARY KEY,
	source TEXT NOT NULL,
	sessions TEXT NOT NULL,
	status TEXT NOT NULL,
	digest TEXT NOT NULL,
	plan_sealed TEXT NOT NULL,
	steps_sealed TEXT NOT NULL,
	approved_by TEXT,
	reasons TEXT,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	undone_at TEXT
);`)
}

// StoreSource is a captured store.
type StoreSource struct {
	Name string    `json:"name"`
	Kind StoreKind `json:"kind"`
	URL  string    `json:"url"`
	// Credentials, sealed at rest and never shown.
	Key           string `json:"-"`
	Secret        string `json:"-"`
	Token         string `json:"-"`
	WebhookSecret string `json:"-"`
	APIVersion    string `json:"api_version,omitempty"`
	Env           string `json:"environment"`
	// Currency is used for refunds, whose records carry no currency.
	Currency      string    `json:"currency"`
	RetentionDays int       `json:"retention_days"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	// Options are settings of one kind of place, such as a bucket's region.
	Options map[string]string `json:"options,omitempty"`

	l *Local // keeps copies for folders and buckets
}

type storeCreds struct {
	Key, Secret, Token, WebhookSecret, APIVersion string
	Options                                       map[string]string `json:",omitempty"`
}

// Connector builds the store's API client.
func (s StoreSource) Connector(c *http.Client) (StoreConnector, error) {
	switch s.Kind {
	case StoreFiles:
		return s.l.folder(s)
	case StoreBucket:
		return s.l.bucket(s, c)
	}
	return NewStoreConnector(StoreConfig{Kind: s.Kind, URL: s.URL, Key: s.Key, Secret: s.Secret,
		Token: s.Token, APIVersion: s.APIVersion, HTTP: c})
}

// ErrNoStore means no captured store has that name.
var ErrNoStore = errors.New("no captured store with that name")

// SaveStore adds or updates a captured store.
func (l *Local) SaveStore(ctx context.Context, s StoreSource) error {
	if strings.TrimSpace(s.Name) == "" {
		return errors.New("a captured store needs a name")
	}
	if _, err := ParseStoreKind(string(s.Kind)); err != nil {
		return err
	}
	if err := s.checkAddress(); err != nil {
		return err
	}
	if s.Env == "" {
		s.Env = "production"
	}
	if s.Currency == "" {
		s.Currency = "USD"
	}
	if s.RetentionDays <= 0 {
		s.RetentionDays = kindRules[s.Kind].keepDays
	}
	b, _ := json.Marshal(storeCreds{s.Key, s.Secret, s.Token, s.WebhookSecret, s.APIVersion, s.Options})
	sealed, err := l.seal(string(b))
	if err != nil {
		return err
	}
	now := l.now().UTC().Format(timeFormat)
	_, err = l.db.ExecContext(ctx, `INSERT INTO rewind_store_sources(name, kind, url, creds_sealed, env, currency, retention_days, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET kind=excluded.kind, url=excluded.url, creds_sealed=excluded.creds_sealed,
		env=excluded.env, currency=excluded.currency, retention_days=excluded.retention_days, updated_at=excluded.updated_at`,
		s.Name, string(s.Kind), s.URL, sealed, s.Env, strings.ToUpper(s.Currency), s.RetentionDays, now, now)
	if err != nil {
		return fmt.Errorf("save captured store: %w", err)
	}
	return nil
}

// Stores lists captured stores by name.
func (l *Local) Stores(ctx context.Context) ([]StoreSource, error) {
	rows, err := l.db.QueryContext(ctx, `SELECT name, kind, url, creds_sealed, env, currency, retention_days, created_at, updated_at FROM rewind_store_sources ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoreSource
	for rows.Next() {
		var s StoreSource
		var sealed, c, u string
		if err := rows.Scan(&s.Name, &s.Kind, &s.URL, &sealed, &s.Env, &s.Currency, &s.RetentionDays, &c, &u); err != nil {
			return nil, err
		}
		plain, err := l.open(sealed)
		if err != nil {
			return nil, err
		}
		var cr storeCreds
		if err := json.Unmarshal([]byte(plain), &cr); err != nil {
			return nil, errors.New("the saved store credentials cannot be read; run capture again")
		}
		s.Key, s.Secret, s.Token, s.WebhookSecret, s.APIVersion, s.Options, s.l = cr.Key, cr.Secret, cr.Token, cr.WebhookSecret, cr.APIVersion, cr.Options, l
		s.CreatedAt, s.UpdatedAt = parseTimeText(c), parseTimeText(u)
		out = append(out, s)
	}
	return out, rows.Err()
}

// Store returns one captured store.
func (l *Local) Store(ctx context.Context, name string) (StoreSource, error) {
	all, err := l.Stores(ctx)
	if err != nil {
		return StoreSource{}, err
	}
	for _, s := range all {
		if s.Name == name {
			return s, nil
		}
	}
	return StoreSource{}, ErrNoStore
}

// StoreCheck is an invariant run after a store recovery (REC-012). It
// returns the problems it found; none means it passed.
type StoreCheck struct {
	Name string
	Run  func(ctx context.Context, api StoreAPI, written []StoreWritten) []string
}

// StoreWritten is an object a store recovery wrote, as read back.
type StoreWritten struct {
	Object string
	ID     string
	Row    Row
	Exists bool
}

// DefaultStoreChecks: stock never negative and order totals never
// negative, on every object the recovery wrote.
var DefaultStoreChecks = []StoreCheck{
	{Name: "stock never negative", Run: func(_ context.Context, _ StoreAPI, w []StoreWritten) []string {
		var out []string
		for _, o := range w {
			if o.Object != ObjectProducts && o.Object != ObjectVariations || !o.Exists {
				continue
			}
			if n, ok := numberOf(o.Row["stock_quantity"]); ok && n < 0 {
				out = append(out, fmt.Sprintf("Product %s has negative stock (%v).", o.ID, o.Row["stock_quantity"]))
			}
			if vs, ok := o.Row["variants"].([]any); ok {
				for _, v := range vs {
					if vm, ok := v.(map[string]any); ok {
						if n, ok := numberOf(vm["inventory_quantity"]); ok && n < 0 {
							out = append(out, fmt.Sprintf("Product %s has a variant with negative stock.", o.ID))
						}
					}
				}
			}
		}
		return out
	}},
	{Name: "order totals never negative", Run: func(_ context.Context, _ StoreAPI, w []StoreWritten) []string {
		var out []string
		for _, o := range w {
			if o.Object != ObjectOrders || !o.Exists {
				continue
			}
			for _, f := range []string{"total", "total_price"} {
				if n, ok := numberOf(o.Row[f]); ok && n < 0 {
					out = append(out, fmt.Sprintf("Order %s has a negative total.", o.ID))
				}
			}
		}
		return out
	}},
}

func numberOf(v any) (float64, bool) {
	switch t := v.(type) {
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	case float64:
		return t, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
		return f, err == nil
	}
	return 0, false
}

// StoreCapture records and recovers one store.
type StoreCapture struct {
	l   *Local
	Src StoreSource
	// Unattributed is the actor of changes no agent session claims
	// (people in the store admin by default).
	Unattributed Actor
	// Checks run after every recovery; nil means DefaultStoreChecks.
	Checks []StoreCheck
	// Reattribute is how long after a webhook an agent write may claim it.
	Reattribute time.Duration
	// HTTP reads objects a webhook only names; nil means a default client.
	HTTP *http.Client
}

// StoreCapture opens capture for a saved store.
func (l *Local) StoreCapture(ctx context.Context, name string) (*StoreCapture, error) {
	s, err := l.Store(ctx, name)
	if err != nil {
		return nil, err
	}
	return &StoreCapture{l: l, Src: s, Unattributed: ActorHuman, Reattribute: 15 * time.Minute}, nil
}

func (c *StoreCapture) now() time.Time { return c.l.now().UTC() }

// storeHash fingerprints a row without the fields that change on every save.
func storeHash(r Row) string {
	if r == nil {
		return ""
	}
	h := sha256.Sum256([]byte(canonical(stripVolatile(r))))
	return hex.EncodeToString(h[:])
}

func stripVolatile(r Row) Row {
	if r == nil {
		return nil
	}
	out := Row{}
	for k, v := range r {
		if !storeVolatile[k] {
			out[k] = v
		}
	}
	return out
}

func (c *StoreCapture) sealRow(r Row) (any, error) {
	if r == nil {
		return nil, nil
	}
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return c.l.seal(string(b))
}

func (c *StoreCapture) openRow(ns sql.NullString) (Row, error) {
	if !ns.Valid || ns.String == "" {
		return nil, nil
	}
	plain, err := c.l.open(ns.String)
	if err != nil {
		return nil, err
	}
	r, err := decodeRow([]byte(plain))
	return withoutNoise(r), err
}

// Observation is one state of a store object seen by capture.
type Observation struct {
	Object    string
	ID        string
	Row       Row
	Deleted   bool
	SessionID string
	Actor     Actor
	// Step is the action of the session that made the change, if known.
	Step string

	// listedAt is when a snapshot started listing. A state recorded after
	// it (an agent write or webhook during the listing) is newer than the
	// listed one, so the observation is skipped instead of reverting it.
	listedAt time.Time
	// at is when it changed, where that is known better than now.
	at time.Time
}

// Observe records an object's new state when it differs from the last
// state seen. It reports whether a change was recorded.
func (c *StoreCapture) Observe(ctx context.Context, o Observation) (bool, error) {
	if err := checkObject(o.Object); err != nil {
		return false, err
	}
	if o.ID == "" {
		return false, errors.New("an observed store object needs an id")
	}
	if o.Actor == "" {
		o.Actor = c.Unattributed
		if o.SessionID != "" {
			o.Actor = ActorAgent
		}
	}
	if !o.Actor.Valid() {
		return false, fmt.Errorf("unknown actor %q", o.Actor)
	}
	tx, err := c.l.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	ok, err := c.observeTx(ctx, tx, o)
	if err != nil || !ok {
		return false, err
	}
	return true, tx.Commit()
}

func (c *StoreCapture) observeTx(ctx context.Context, tx *sql.Tx, o Observation) (bool, error) {
	if !o.listedAt.IsZero() {
		var last sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT MAX(committed_at) FROM rewind_store_changes WHERE source=? AND object=? AND object_id=?`,
			c.Src.Name, o.Object, o.ID).Scan(&last); err != nil {
			return false, err
		}
		if last.Valid && parseTimeText(last.String).After(o.listedAt) {
			return false, nil // recorded during the listing: newer than what was listed
		}
	}
	prev, prevHash, exists, err := c.lastSeen(ctx, tx, o.Object, o.ID)
	if err != nil {
		return false, err
	}
	var row Row
	if !o.Deleted {
		if o.Row == nil {
			return false, errors.New("an observed store object needs its fields")
		}
		row = withoutNoise(o.Row)
	}
	hash := storeHash(row)
	now := c.now().Format(timeFormat)
	if !o.at.IsZero() {
		now = o.at.UTC().Format(timeFormat)
	}
	switch {
	case !exists && o.Deleted:
		return false, nil
	case exists && !o.Deleted && hash == prevHash:
		return false, nil
	}
	op := OpUpdate
	if !exists {
		op = OpInsert
	} else if o.Deleted {
		op = OpDelete
	}
	before, err := c.sealRow(prev)
	if err != nil {
		return false, err
	}
	after, err := c.sealRow(row)
	if err != nil {
		return false, err
	}
	var sess any
	if o.SessionID != "" {
		sess = o.SessionID
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO rewind_store_changes(source, object, object_id, op, before_sealed, after_sealed, after_hash, session_id, actor, committed_at, step)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`, c.Src.Name, o.Object, o.ID, string(op), before, after, hash, sess, string(o.Actor), now, o.Step); err != nil {
		return false, fmt.Errorf("record store change: %w", err)
	}
	if c.Src.Kind == StoreFiles {
		return true, c.l.indexFile(ctx, tx, c.Src.Name, o.ID, row)
	}
	if o.Deleted {
		_, err = tx.ExecContext(ctx, `DELETE FROM rewind_store_rows WHERE source=? AND object=? AND object_id=?`, c.Src.Name, o.Object, o.ID)
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO rewind_store_rows(source, object, object_id, data_sealed, hash, seen_at) VALUES (?,?,?,?,?,?)
			ON CONFLICT(source, object, object_id) DO UPDATE SET data_sealed=excluded.data_sealed, hash=excluded.hash, seen_at=excluded.seen_at`,
			c.Src.Name, o.Object, o.ID, after, hash, now)
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// lastSeen is the last state recorded of an object.
func (c *StoreCapture) lastSeen(ctx context.Context, q queryRower, object, id string) (row Row, hash string, exists bool, err error) {
	if c.Src.Kind == StoreFiles {
		return c.l.indexedFile(ctx, q, c.Src.Name, id)
	}
	var sealed sql.NullString
	err = q.QueryRowContext(ctx, `SELECT data_sealed, hash FROM rewind_store_rows WHERE source=? AND object=? AND object_id=?`, c.Src.Name, object, id).Scan(&sealed, &hash)
	if err == sql.ErrNoRows {
		return nil, "", false, nil
	}
	if err != nil {
		return nil, "", false, err
	}
	row, err = c.openRow(sealed)
	return row, hash, err == nil, err
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// RecordAgentWrite records a write an agent made through Kestiro, with its
// session. before, when known, is the object as the agent's call found it;
// if it differs from the last state seen, someone else changed the object
// first, and that change is recorded for them. When a webhook already
// recorded this exact state moments ago without a session, the change is
// claimed for the agent instead of being recorded twice.
func (c *StoreCapture) RecordAgentWrite(ctx context.Context, sessionID, object, id string, before, after Row, deleted bool) error {
	_, err := c.recordAgentWrite(ctx, sessionID, object, id, before, after, deleted, 0)
	return err
}

// recordAgentWrite also says whether there was anything to record. Changes
// up to number "since" were there before the agent's request.
func (c *StoreCapture) recordAgentWrite(ctx context.Context, sessionID, object, id string, before, after Row, deleted bool, since int64) (bool, error) {
	if strings.TrimSpace(sessionID) == "" {
		return false, errors.New("an agent write needs the agent's session id")
	}
	tx, err := c.l.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if before != nil {
		if _, err := c.observeTx(ctx, tx, Observation{Object: object, ID: id, Row: before, Actor: c.Unattributed}); err != nil {
			return false, err
		}
	}
	ok, err := c.observeTx(ctx, tx, Observation{Object: object, ID: id, Row: after, Deleted: deleted, SessionID: sessionID, Actor: ActorAgent})
	if err != nil {
		return false, err
	}
	if !ok && (before == nil || deleted || storeHash(before) != storeHash(after)) {
		// Claim the latest unattributed change with the same result.
		var cid int64
		var sess sql.NullString
		var hash, at string
		err := tx.QueryRowContext(ctx, `SELECT id, session_id, after_hash, committed_at FROM rewind_store_changes
			WHERE source=? AND object=? AND object_id=? ORDER BY id DESC LIMIT 1`, c.Src.Name, object, id).Scan(&cid, &sess, &hash, &at)
		if err != nil && err != sql.ErrNoRows {
			return false, err
		}
		want := ""
		if !deleted {
			want = storeHash(withoutNoise(after))
		}
		if err == nil && cid > since && !sess.Valid && hash == want && c.now().Sub(parseTimeText(at)) <= c.Reattribute {
			if _, err := tx.ExecContext(ctx, `UPDATE rewind_store_changes SET session_id=?, actor=? WHERE id=?`, sessionID, string(ActorAgent), cid); err != nil {
				return false, err
			}
			ok = true
		}
	}
	return ok, tx.Commit()
}

// recordOwnWrite records what a recovery or its undo wrote. The store's
// webhook for that write can be here first, and then it looks like a
// person's edit: such changes made since then and only to what the step
// writes are Kestiro's own.
func (c *StoreCapture) recordOwnWrite(ctx context.Context, session string, s BatchStep, id string, row Row, exists bool, since time.Time) error {
	o := Observation{Object: s.Object, ID: id, Row: row, Deleted: !exists, SessionID: session, Actor: ActorSystem}
	if !exists {
		o.Row = nil
	}
	if _, err := c.Observe(ctx, o); err != nil {
		return err
	}
	changes, err := c.Changes(ctx, StoreChangeFilter{Object: s.Object, ID: id, Since: since})
	if err != nil {
		return err
	}
	mine := func(ch Change) bool {
		if ch.Before == nil || ch.After == nil {
			return s.Op != BatchUpdate
		}
		for _, f := range changedFields(stripVolatile(ch.Before), stripVolatile(ch.After)) {
			_, wrote := s.Fields[f]
			_, back := s.Before[f]
			if s.Op == BatchDelete {
				wrote, back = f == "sku" || f == "global_unique_id" || f == "status", false
			}
			if !wrote && !back && storeFieldUse(c.Src.Kind, s.Object, f, ch.After) != fieldDerived {
				return false
			}
		}
		return true
	}
	for _, ch := range changes {
		if ch.SessionID != "" || !mine(ch) {
			continue
		}
		if _, err := c.l.db.ExecContext(ctx, `UPDATE rewind_store_changes SET session_id=?, actor=? WHERE id=? AND session_id IS NULL`, session, string(ActorSystem), ch.ID); err != nil {
			return err
		}
	}
	return nil
}

// SnapshotReport says what a snapshot found.
type SnapshotReport struct {
	Source  string         `json:"source"`
	Objects map[string]int `json:"objects"`
	Changes int            `json:"changes"`
	Removed int            `json:"removed"`
}

// Snapshot lists every object of the given types and records what changed
// since the last state seen; objects no longer listed are recorded as
// removed. A type whose listing fails is skipped entirely, so a partial
// listing never looks like mass deletion.
func (c *StoreCapture) Snapshot(ctx context.Context, conn StoreConnector, objects []string) (*SnapshotReport, error) {
	whole := len(objects) == 0
	if whole {
		objects = c.Src.Kind.Objects()
	}
	switch t := conn.(type) {
	case *Bucket:
		return c.lookAtBucket(ctx, t, "")
	case *Folder:
		return c.lookAtFolder(ctx)
	}
	rep := &SnapshotReport{Source: c.Src.Name, Objects: map[string]int{}}
	for _, obj := range objects {
		seen := map[string]Row{}
		// Changes recorded after this moment (agent writes, webhooks) are
		// newer than what the listing returns and are left as recorded.
		listedAt := c.now()
		if err := conn.List(ctx, obj, func(id string, r Row) error {
			seen[id] = r
			return nil
		}); err != nil {
			return rep, fmt.Errorf("list %s: %w", obj, err)
		}
		rep.Objects[obj] = len(seen)
		known, err := c.knownIDs(ctx, obj)
		if err != nil {
			return rep, err
		}
		for _, id := range sortedKeys(seen) {
			ok, err := c.Observe(ctx, Observation{Object: obj, ID: id, Row: seen[id], listedAt: listedAt})
			if err != nil {
				return rep, err
			}
			if ok {
				rep.Changes++
			}
		}
		for _, id := range known {
			if _, ok := seen[id]; ok {
				continue
			}
			ok, err := c.Observe(ctx, Observation{Object: obj, ID: id, Deleted: true, listedAt: listedAt})
			if err != nil {
				return rep, err
			}
			if ok {
				rep.Changes++
				rep.Removed++
			}
		}
	}
	if whole {
		if err := c.l.SaveCheckup(ctx, Checkup{Kind: CleanupStore, Name: c.Src.Name, CheckedAt: c.now(), Recording: true}); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

func (c *StoreCapture) knownIDs(ctx context.Context, object string) ([]string, error) {
	rows, err := c.l.db.QueryContext(ctx, `SELECT object_id FROM rewind_store_rows WHERE source=? AND object=? ORDER BY object_id`, c.Src.Name, object)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// WebhookHandler receives the store's webhooks. Each must carry a valid
// signature made with the store's webhook secret; others get 401.
func (c *StoreCapture) WebhookHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "use POST", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxStoreBody))
		if err != nil {
			http.Error(w, "could not read the request", http.StatusBadRequest)
			return
		}
		if err := VerifyStoreWebhook(c.Src.Kind, []byte(c.Src.WebhookSecret), body, r.Header); err != nil {
			http.Error(w, "signature check failed", http.StatusUnauthorized)
			return
		}
		ev, err := ParseStoreWebhook(c.Src.Kind, r.Header, body)
		if err != nil {
			http.Error(w, "could not read the webhook", http.StatusBadRequest)
			return
		}
		meta := readWebhookMeta(c.Src.Kind, r.Header, body)
		meta.Object, meta.ID = ev.Object, ev.ID
		if ev.Privacy != "" {
			meta.Object, meta.ID = "privacy", ev.Privacy
		}
		replay, older, err := c.seenWebhook(r.Context(), meta)
		if err != nil {
			http.Error(w, "could not record the change", http.StatusInternalServerError)
			return
		}
		if replay || older {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if ev.Privacy == "customers/redact" {
			if err := c.RedactCustomer(r.Context(), ev.CustomerID, ev.OrderIDs); err != nil {
				http.Error(w, "could not erase the customer's history", http.StatusInternalServerError)
				return
			}
			_ = c.noteWebhook(r.Context(), meta)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if ev.Privacy == "shop/redact" {
			if err := c.RedactShop(r.Context()); err != nil {
				http.Error(w, "could not erase the shop's history", http.StatusInternalServerError)
				return
			}
			_ = c.noteWebhook(r.Context(), meta)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if ev.Deleted && ev.Object == ObjectProducts && c.Src.Kind == StoreWooCommerce {
			// The payload of a removal is only a number, which may be a variation's.
			var id string
			err := c.l.db.QueryRowContext(r.Context(), `SELECT object_id FROM rewind_store_rows WHERE source = ? AND object = ? AND object_id LIKE ?`,
				c.Src.Name, ObjectVariations, "%/"+ev.ID).Scan(&id)
			if err == nil {
				ev.Object, ev.ID = ObjectVariations, id
			}
		}
		if ev.partial {
			// Read the object itself, so that its history has one form.
			conn, err := c.Src.Connector(c.HTTP)
			if err == nil {
				var ok bool
				if ev.Row, ok, err = conn.Get(r.Context(), ev.Object, ev.ID); err == nil && !ok {
					ev.Deleted, ev.Row = true, nil
				}
			}
			if err != nil {
				http.Error(w, "could not read the object from the store", http.StatusBadGateway)
				return
			}
		}
		if !ev.Ignored {
			if _, err := c.Observe(r.Context(), Observation{Object: ev.Object, ID: ev.ID, Row: ev.Row, Deleted: ev.Deleted}); err != nil {
				http.Error(w, "could not record the change", http.StatusInternalServerError)
				return
			}
		}
		if err := c.noteWebhook(r.Context(), meta); err != nil {
			http.Error(w, "could not record the change", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

// StoreChangeFilter selects recorded store changes.
type StoreChangeFilter struct {
	Sessions []string
	Object   string
	ID       string
	AfterID  int64
	Since    time.Time
}

// StepOf names one action of a session where a session is asked for.
func StepOf(session, step string) string { return session + "#" + step }

func cutStep(s string) (session, step string, ok bool) {
	i := strings.LastIndexByte(s, '#')
	if i <= 0 || i == len(s)-1 {
		return s, "", false
	}
	return s[:i], s[i+1:], true
}

// Changes returns recorded store changes in the order they happened. Each
// Change has Table set to the object type and Key {"id": object id}.
func (c *StoreCapture) Changes(ctx context.Context, f StoreChangeFilter) ([]Change, error) {
	q := `SELECT id, object, object_id, op, before_sealed, after_sealed, session_id, actor, committed_at, step FROM rewind_store_changes WHERE source=?`
	args := []any{c.Src.Name}
	if len(f.Sessions) > 0 {
		var match []string
		for _, s := range f.Sessions {
			match = append(match, `session_id=?`)
			args = append(args, s)
			if ses, step, ok := cutStep(s); ok {
				match = append(match, `(session_id=? AND step=?)`)
				args = append(args, ses, step)
			}
		}
		q += ` AND (` + strings.Join(match, " OR ") + `)`
	}
	if f.Object != "" {
		q += ` AND object=?`
		args = append(args, f.Object)
	}
	if f.ID != "" {
		q += ` AND object_id=?`
		args = append(args, f.ID)
	}
	if f.AfterID > 0 {
		q += ` AND id>?`
		args = append(args, f.AfterID)
	}
	if !f.Since.IsZero() {
		q += ` AND committed_at>=?`
		args = append(args, f.Since.UTC().Format(timeFormat))
	}
	q += ` ORDER BY id`
	rows, err := c.l.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Change
	for rows.Next() {
		var ch Change
		var obj, oid, op, actor, at string
		var b, a, sess sql.NullString
		if err := rows.Scan(&ch.ID, &obj, &oid, &op, &b, &a, &sess, &actor, &at, &ch.Step); err != nil {
			return nil, err
		}
		if ch.Before, err = c.openRow(b); err != nil {
			return nil, err
		}
		if ch.After, err = c.openRow(a); err != nil {
			return nil, err
		}
		ch.Table, ch.Key, ch.Op, ch.Actor = obj, Row{"id": oid}, Op(op), Actor(actor)
		ch.SessionID, ch.CommittedAt = nullString(sess), parseTimeText(at)
		out = append(out, ch)
	}
	return out, rows.Err()
}

// Sessions summarises store sessions with changes at or after since.
func (c *StoreCapture) Sessions(ctx context.Context, since time.Time) ([]SessionSummary, error) {
	rows, err := c.l.db.QueryContext(ctx, `SELECT session_id, actor, object, op, COUNT(*), MIN(committed_at), MAX(committed_at)
		FROM rewind_store_changes WHERE source=? AND session_id IS NOT NULL AND committed_at>=?
		GROUP BY session_id, actor, object, op`, c.Src.Name, since.UTC().Format(timeFormat))
	if err != nil {
		return nil, err
	}
	by := map[string]*SessionSummary{}
	for rows.Next() {
		var sid, actor, obj, op, first, last string
		var n int64
		if err := rows.Scan(&sid, &actor, &obj, &op, &n, &first, &last); err != nil {
			rows.Close()
			return nil, err
		}
		s := by[sid]
		if s == nil {
			s = &SessionSummary{Source: c.Src.Name, SessionID: sid, Actor: Actor(actor), Tables: map[string]int{}}
			by[sid] = s
		}
		if Actor(actor) == ActorAgent {
			s.Actor = ActorAgent
		}
		f, l := parseTimeText(first), parseTimeText(last)
		if s.First.IsZero() || f.Before(s.First) {
			s.First = f
		}
		if l.After(s.Last) {
			s.Last = l
		}
		s.Changes += n
		s.Tables[obj] += int(n)
		switch Op(op) {
		case OpInsert:
			s.Inserts += n
		case OpUpdate:
			s.Updates += n
		case OpDelete:
			s.Deletes += n
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	held, err := c.held(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]SessionSummary, 0, len(by))
	for _, s := range by {
		if h := held[s.SessionID]; h != nil {
			s.RecoveryID, s.Unfinished = h.id, h.status == StatusApplied
			if s.NewChanges, err = c.newChanges(ctx, s.SessionID, h); err != nil {
				return nil, err
			}
		}
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Last.Equal(out[j].Last) {
			return out[i].Last.After(out[j].Last)
		}
		return out[i].SessionID < out[j].SessionID
	})
	return out, nil
}

// Purge deletes store change history older than the store's retention
// (REC-015). The last seen state of each object is kept, because it is
// the baseline the next change is compared with.
func (c *StoreCapture) Purge(ctx context.Context) (int64, error) {
	if c.Src.Kind == StoreFiles || c.Src.Kind == StoreBucket {
		defer func() { _ = c.l.dropOldCopies(ctx) }()
	}
	cutoff := c.now().Add(-c.keep()).Format(timeFormat)
	res, err := c.l.db.ExecContext(ctx, `DELETE FROM rewind_store_changes WHERE source=? AND committed_at<?`, c.Src.Name, cutoff)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if _, err := c.l.db.ExecContext(ctx, `DELETE FROM rewind_store_recoveries WHERE source=? AND created_at<?`, c.Src.Name, cutoff); err != nil {
		return n, err
	}
	return n, nil
}

// keep is how long the store's change history is kept.
func (c *StoreCapture) keep() time.Duration {
	if c.Src.RetentionDays <= 0 {
		return time.Duration(max(kindRules[c.Src.Kind].keepDays, 14)) * 24 * time.Hour
	}
	return time.Duration(c.Src.RetentionDays) * 24 * time.Hour
}

func (c *StoreCapture) undoneRecoveries(ctx context.Context) (map[string]bool, error) {
	rows, err := c.l.db.QueryContext(ctx, `SELECT id FROM rewind_store_recoveries WHERE source=? AND status=?`, c.Src.Name, string(StatusUndone))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// storeHold is the newest recovery in effect that put a session back, with
// the changes that it and the ones before it put back.
type storeHold struct {
	id     string
	status Status
	ids    []int64
	done   idSet
}

// held maps sessions to the recoveries in effect. Their plans name every
// change they are about.
func (c *StoreCapture) held(ctx context.Context) (map[string]*storeHold, error) {
	rows, err := c.l.db.QueryContext(ctx, `SELECT id, status, sessions, plan_sealed FROM rewind_store_recoveries WHERE source=? AND status IN ('applied','verified') ORDER BY created_at, rowid`, c.Src.Name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*storeHold{}
	for rows.Next() {
		var id, status, sess, sealed string
		if err := rows.Scan(&id, &status, &sess, &sealed); err != nil {
			return nil, err
		}
		text, err := c.l.open(sealed)
		if err != nil {
			return nil, err
		}
		var plan struct {
			Steps []struct {
				Changes []int64 `json:"changes"`
			} `json:"steps"`
		}
		if err := json.Unmarshal([]byte(text), &plan); err != nil {
			return nil, fmt.Errorf("read recovery plan: %w", err)
		}
		var list []string
		_ = json.Unmarshal([]byte(sess), &list)
		for _, s := range list {
			h := out[s]
			if h == nil {
				h = &storeHold{}
				out[s] = h
			}
			h.id, h.status = id, Status(status)
			for _, st := range plan.Steps {
				h.ids = append(h.ids, st.Changes...)
			}
		}
	}
	for _, h := range out {
		h.done, h.ids = newIDSet(h.ids), nil
	}
	return out, rows.Err()
}

// newChanges counts what a session changed after it was recovered.
func (c *StoreCapture) newChanges(ctx context.Context, session string, h *storeHold) (int64, error) {
	rows, err := c.l.db.QueryContext(ctx, `SELECT id FROM rewind_store_changes WHERE source=? AND session_id=?`, c.Src.Name, session)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := int64(0)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return 0, err
		}
		if !h.done.has(id) {
			n++
		}
	}
	return n, rows.Err()
}

// scopeChanges reads what the sessions changed and no recovery has put back
// yet. A session with nothing new is refused, so nobody recovers the same
// work twice.
func (c *StoreCapture) scopeChanges(ctx context.Context, sessions []string) (changes []Change, notes []string, err error) {
	held, err := c.held(ctx)
	if err != nil {
		return nil, nil, err
	}
	all, err := c.Changes(ctx, StoreChangeFilter{Sessions: sessions})
	if err != nil {
		return nil, nil, err
	}
	if len(all) == 0 {
		return nil, nil, ErrNoChanges
	}
	left := map[string]int{}
	for _, ch := range all {
		// A change counts for its session and for its own step.
		done := false
		for _, s := range []string{ch.SessionID, StepOf(ch.SessionID, ch.Step)} {
			if h := held[s]; h != nil && h.done.has(ch.ID) {
				done = true
			}
		}
		if !done {
			left[ch.SessionID]++
			left[StepOf(ch.SessionID, ch.Step)]++
			changes = append(changes, ch)
		}
	}
	if len(changes) == 0 {
		for _, s := range sessions {
			base, _, _ := cutStep(s)
			for _, n := range []string{s, base} {
				if h := held[n]; h != nil {
					return nil, nil, fmt.Errorf("%w (session %s, recovery %s: nothing changed since)", ErrAlreadyRecovered, s, h.id)
				}
			}
		}
	}
	for _, s := range sessions {
		switch h := held[s]; {
		case h == nil:
		case h.status == StatusApplied:
			return nil, nil, fmt.Errorf("%w (session %s, recovery %s: it has not finished, so continue it first)", ErrAlreadyRecovered, s, h.id)
		case left[s] == 0:
			return nil, nil, fmt.Errorf("%w (session %s, recovery %s: nothing changed since)", ErrAlreadyRecovered, s, h.id)
		default:
			notes = append(notes, heldNote(s, h.id))
		}
	}
	return changes, notes, nil
}

// ---------------------------------------------------------------- planning

// moneyOf reads an order's or refund's amount in minor units.
func (c *StoreCapture) moneyOf(object string, r Row) (int64, string, bool) {
	if r == nil {
		return 0, "", false
	}
	switch object {
	case ObjectCharges:
		return amountMinor(MoneySpec{Amount: "amount", Unit: "minor", Currency: "currency", DefaultCurrency: c.Src.Currency}, r)
	case ObjectOrders:
		f := "total"
		if c.Src.Kind == StoreShopify {
			f = "total_price"
		}
		return amountMinor(MoneySpec{Amount: f, Unit: "major", Currency: "currency", DefaultCurrency: c.Src.Currency}, r)
	case ObjectRefunds:
		if c.Src.Kind == StoreStripe {
			return amountMinor(MoneySpec{Amount: "amount", Unit: "minor", Currency: "currency", DefaultCurrency: c.Src.Currency}, r)
		}
		if c.Src.Kind == StoreShopify {
			var sum int64
			cur := c.Src.Currency
			found := false
			txs, _ := r["transactions"].([]any)
			for _, t := range txs {
				tm, ok := t.(map[string]any)
				if !ok || (tm["kind"] != "refund" && tm["kind"] != nil) {
					continue
				}
				m, cc, ok := amountMinor(MoneySpec{Amount: "amount", Unit: "major", Currency: "currency", DefaultCurrency: c.Src.Currency}, Row(tm))
				if ok {
					sum += m
					cur, found = cc, true
				}
			}
			return sum, cur, found
		}
		m, cur, ok := amountMinor(MoneySpec{Amount: "amount", Unit: "major", DefaultCurrency: c.Src.Currency}, r)
		if m < 0 {
			m = -m
		}
		return m, cur, ok
	}
	return 0, "", false
}

// orderPaid reports whether a customer paid for an order.
func (c *StoreCapture) orderPaid(r Row) bool {
	if r == nil {
		return false
	}
	if c.Src.Kind == StoreShopify {
		s, _ := r["financial_status"].(string)
		switch strings.ToLower(s) {
		case "paid", "partially_paid", "partially_refunded":
			return true
		}
		return false
	}
	if d, ok := r["date_paid"]; ok && d != nil && d != "" {
		return true
	}
	if p, ok := r["set_paid"].(bool); ok && p {
		return true
	}
	s, _ := r["status"].(string)
	switch strings.ToLower(s) {
	case "processing", "completed":
		return true
	}
	return false
}

func customerOf(object, id string, r Row) string {
	switch object {
	case ObjectCustomers:
		return id
	case ObjectOrders:
		if v := idString(r["customer_id"]); v != "" && v != "0" {
			return v
		}
		if m, ok := r["customer"].(map[string]any); ok {
			if v := idString(m["id"]); v != "" {
				return v
			}
		}
		if b, ok := r["billing"].(map[string]any); ok {
			if e, _ := b["email"].(string); e != "" {
				return "email:" + strings.ToLower(e)
			}
		}
		if e, _ := r["email"].(string); e != "" {
			return "email:" + strings.ToLower(e)
		}
	}
	return ""
}

func (c *StoreCapture) formatMoney(minor int64, cur string) string {
	return policy.FormatMinor(minor, cur)
}

var objectRank = map[string]int{ObjectCustomers: 0, ObjectProducts: 1, ObjectVariations: 2, ObjectPrices: 2, ObjectOrders: 3, ObjectCharges: 3, ObjectRefunds: 4}

func compareIDs(a, b string) int {
	x, e1 := strconv.ParseInt(a, 10, 64)
	y, e2 := strconv.ParseInt(b, 10, 64)
	if e1 == nil && e2 == nil {
		switch {
		case x < y:
			return -1
		case x > y:
			return 1
		}
		return 0
	}
	return strings.Compare(a, b)
}

// uniqueFields that a store refuses to duplicate.
var storeUnique = map[string][]string{ObjectCustomers: {"email"}, ObjectProducts: {"sku"}, ObjectVariations: {"sku"}}

// Preview builds the store recovery plan without writing anything. api is
// read for the objects' current state.
func (c *StoreCapture) Preview(ctx context.Context, api StoreAPI, sessions []string, o PlanOptions) (*Plan, error) {
	return c.buildPlan(ctx, api, sessions, o.Resolutions)
}

type storeRow struct {
	object, id string
	session    []Change
	later      []Change
}

// removed reports an object the agent took away, so it is put back.
func (r *storeRow) removed() bool {
	return r.session[len(r.session)-1].After == nil && r.session[0].Before != nil
}

func (c *StoreCapture) buildPlan(ctx context.Context, api StoreAPI, sessions []string, res map[string]Resolution) (*Plan, error) {
	sessions = uniqSorted(sessions)
	if len(sessions) == 0 {
		return nil, errors.New("name at least one session")
	}
	if c.Src.Kind == StoreFiles {
		// What people did since the last look is theirs, and is copied.
		o := lookOptions{}
		if c.Src.URL == "" {
			o.under = []string{}
		}
		if _, err := c.lookNow(ctx, o, "", ActorHuman); err != nil {
			return nil, err
		}
	}
	sch, notes, err := c.scopeChanges(ctx, sessions)
	if err != nil {
		return nil, err
	}
	inSet := map[string]bool{}
	for _, s := range sessions {
		inSet[s] = true
	}
	ours := func(ch Change) bool {
		return inSet[ch.SessionID] || ch.Step != "" && inSet[StepOf(ch.SessionID, ch.Step)]
	}
	rowsBy := map[string]*storeRow{}
	var order []string
	activity := map[string]*TableActivity{}
	for _, ch := range sch {
		id := idString(ch.Key["id"])
		k := ch.Table + "/" + id
		r := rowsBy[k]
		if r == nil {
			r = &storeRow{object: ch.Table, id: id}
			rowsBy[k] = r
			order = append(order, k)
		}
		r.session = append(r.session, ch)
		a := activity[ch.Table]
		if a == nil {
			a = &TableActivity{Table: ch.Table}
			activity[ch.Table] = a
		}
		switch ch.Op {
		case OpInsert:
			a.Inserts++
		case OpUpdate:
			a.Updates++
		case OpDelete:
			a.Deletes++
		}
		a.MaxRowsOneWrite++
	}
	p := &Plan{Version: 1, Source: c.Src.Name, Engine: Engine(c.Src.Kind), Sessions: sessions,
		Impact: Impact{Tables: map[string]int{}}, GeneratedAt: c.now(), Warnings: notes}
	for _, k := range sortedKeys(activity) {
		p.Activity = append(p.Activity, *activity[k])
	}
	customers := map[string]bool{}
	emailToCustomer := map[string]string{}
	money := map[string]*MoneyImpact{}
	addMoney := func(cur string, changed, net, agent int64) {
		m := money[cur]
		if m == nil {
			m = &MoneyImpact{Currency: cur}
			money[cur] = m
		}
		m.ChangedMinor += abs64(changed)
		m.NetMinor += net
		m.AgentMinor += agent
		m.Rows++
	}
	// Unique values of objects as last seen, for re-insert checks.
	unique, err := c.uniqueIndex(ctx)
	if err != nil {
		return nil, err
	}
	undone, err := c.undoneRecoveries(ctx)
	if err != nil {
		return nil, err
	}
	// What is put back is planned last: by then it is known which values the
	// plan frees, for example the SKU of the agent's own copy.
	sort.SliceStable(order, func(a, b int) bool { return !rowsBy[order[a]].removed() && rowsBy[order[b]].removed() })
	fo, _ := api.(*Folder)
	left := map[string]bool{} // databases, and whether the agent added them
	for _, k := range order {
		r := rowsBy[k]
		if fo != nil {
			if main, live := fo.liveDatabase(r.id); live {
				left[main] = left[main] || main == r.id && r.session[0].Before == nil
				continue
			}
		}
		last := r.session[len(r.session)-1]
		later, err := c.Changes(ctx, StoreChangeFilter{Object: r.object, ID: r.id, AfterID: last.ID})
		if err != nil {
			return nil, err
		}
		for _, ch := range later {
			// A recovery that was undone and its undo cancel out.
			if !ours(ch) && !undone[strings.TrimSuffix(ch.SessionID, "-undo")] {
				r.later = append(r.later, ch)
			}
		}
		st, err := c.classify(ctx, api, r, res, unique, p)
		if err != nil {
			return nil, err
		}
		p.Steps = append(p.Steps, *st)
		p.Impact.Tables[r.object]++
		for _, f := range storeUnique[r.object] {
			v, _ := st.Current[f].(string)
			if set, writes := st.Set[f]; v != "" && st.Write && (st.Kind == StepDelete || writes && !valueEqual(set, v)) {
				delete(unique[r.object+"\x00"+f+"\x00"+strings.ToLower(v)], r.id)
			}
		}
		cur := st.Current
		if cur == nil {
			cur = st.Original
		}
		if cu := customerOf(r.object, r.id, cur); cu != "" {
			customers[cu] = true
		}
		if r.object == ObjectCustomers {
			for _, row := range []Row{cur, st.Original} {
				if row == nil {
					continue
				}
				if e, _ := row["email"].(string); e != "" {
					emailToCustomer["email:"+strings.ToLower(e)] = r.id
				}
			}
		}
		if r.object == ObjectOrders {
			p.Impact.Orders++
		}
		if r.object == ObjectOrders || isMoney(r.object) {
			now, curA, ok1 := c.moneyOf(r.object, st.Current)
			after, curB, ok2 := c.moneyOf(r.object, st.Result)
			orig, _, _ := c.moneyOf(r.object, st.Original)
			agentAfter, _, _ := c.moneyOf(r.object, last.After)
			ccy := curA
			if ccy == "" {
				ccy = curB
			}
			if ok1 || ok2 {
				if !st.Write {
					after = now
				}
				addMoney(ccy, after-now, after-now, agentAfter-orig)
			}
		}
		if r.object == ObjectCustomers || (r.object == ObjectOrders && st.Write) {
			p.TouchesPII = true
		}
	}
	if err := c.relink(ctx, api, p); err != nil {
		return nil, err
	}
	if fo != nil {
		if err := c.settleDatabases(ctx, fo, p, rowsBy, left, res, ours, undone); err != nil {
			return nil, err
		}
		fo.settleFolders(ctx, p)
	}
	for email, id := range emailToCustomer {
		if customers[email] {
			delete(customers, email)
			customers[id] = true
		}
	}
	p.Impact.Customers = len(customers)
	for _, cur := range sortedKeys(money) {
		m := money[cur]
		p.Impact.Money = append(p.Impact.Money, *m)
		if m.ChangedMinor != 0 || m.AgentMinor != 0 {
			p.TouchesMoney = true
		}
	}
	if len(p.OwnerTasks) > 0 {
		p.TouchesMoney = true
	}
	orderStoreSteps(p)
	for i := range p.Steps {
		s := &p.Steps[i]
		switch s.Kind {
		case StepRestore:
			p.Summary.Restore++
		case StepMerge:
			p.Summary.Merge++
		case StepConflict:
			p.Summary.Conflicts++
		case StepDelete:
			p.Summary.Deletes++
		case StepReinsert:
			p.Summary.Reinserts++
		case StepKeep:
			p.Summary.Kept++
		}
		if s.Write {
			p.Summary.RowsWritten++
		}
		if s.Blocking {
			p.Blocked = true
			p.BlockReasons = append(p.BlockReasons, s.Ref+": "+s.Note)
		}
	}
	p.Summary.RowsTouched = len(p.Steps)
	if p.Summary.Reinserts > 0 && !kindRules[c.Src.Kind].sameIDs {
		p.Warnings = append(p.Warnings, "Objects that are put back as new objects get new numbers from the store; links to their old numbers, for example in emails, will not follow them.")
	}
	people, statuses := false, false
	for _, s := range p.Steps {
		people = people || s.Write && s.Table == ObjectCustomers && s.Kind == StepReinsert
		statuses = statuses || s.Write && s.Table == ObjectOrders && s.Kind != StepDelete && s.Set["status"] != nil
	}
	if people && c.Src.Kind.IsShop() {
		p.Warnings = append(p.Warnings, "The store does not give a customer's password back: customers who are put back choose a new one, and the store may send them its email for new customers.")
	}
	if statuses {
		p.Warnings = append(p.Warnings, "The store may send its usual emails, for example \"order completed\", when the status of an order is put back.")
	}
	word := c.Src.Kind.Word()
	p.Warnings = append(p.Warnings, "A "+word+" has no transactions: the recovery runs step by step and can be resumed if the "+word+" stops answering; if its checks fail, every step is reversed.")
	p.Digest = p.computeDigest()
	return p, nil
}

func (c *StoreCapture) uniqueIndex(ctx context.Context) (map[string]map[string]string, error) {
	out := map[string]map[string]string{}
	if !c.Src.Kind.IsShop() {
		return out, nil // nothing refuses the same value twice
	}
	for obj, fields := range storeUnique {
		rows, err := c.l.db.QueryContext(ctx, `SELECT object_id, data_sealed FROM rewind_store_rows WHERE source=? AND object=?`, c.Src.Name, obj)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			var sealed sql.NullString
			if err := rows.Scan(&id, &sealed); err != nil {
				rows.Close()
				return nil, err
			}
			r, err := c.openRow(sealed)
			if err != nil {
				rows.Close()
				return nil, err
			}
			for _, f := range fields {
				if v, _ := r[f].(string); v != "" {
					k := obj + "\x00" + f + "\x00" + strings.ToLower(v)
					if out[k] == nil {
						out[k] = map[string]string{}
					}
					out[k][id] = id
				}
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func agentFieldsOf(changes []Change) map[string]bool {
	out := map[string]bool{}
	for _, ch := range changes {
		for _, f := range changedFields(stripVolatile(ch.Before), stripVolatile(ch.After)) {
			if f != "id" {
				out[f] = true
			}
		}
	}
	return out
}

func (c *StoreCapture) classify(ctx context.Context, api StoreAPI, r *storeRow, res map[string]Resolution, unique map[string]map[string]string, p *Plan) (*Step, error) {
	first, last := r.session[0], r.session[len(r.session)-1]
	target, agentAfter := first.Before, last.After
	ref := r.object + "/" + r.id
	st := &Step{Table: r.object, Ref: ref, Key: Row{"id": r.id}, Original: target}
	for _, ch := range r.session {
		st.Changes = appendUnique(st.Changes, ch.ID)
	}
	current, exists, err := api.Get(ctx, r.object, r.id)
	if err != nil {
		return nil, fmt.Errorf("read %s from the %s: %w", ref, c.Src.Kind.Word(), err)
	}
	if exists {
		st.Current = current
	}
	laterFields := map[string]bool{}
	for _, ch := range r.later {
		for _, f := range changedFields(stripVolatile(ch.Before), stripVolatile(ch.After)) {
			if storeFieldUse(c.Src.Kind, r.object, f, ch.After) != fieldDerived {
				laterFields[f] = true
			}
		}
	}
	// What the history says the object looks like now.
	recorded, recordedExists := agentAfter, agentAfter != nil
	if n := len(r.later); n > 0 {
		recorded, recordedExists = r.later[n-1].After, r.later[n-1].After != nil
	}
	if exists && recorded != nil {
		// Fields present in both but different were changed outside the
		// recorded history (a missed webhook): treat them as later edits.
		for _, f := range changedFields(stripVolatile(recorded), stripVolatile(current)) {
			_, inA := recorded[f]
			_, inB := current[f]
			if inA && inB && f != "id" && storeFieldUse(c.Src.Kind, r.object, f, current) != fieldDerived {
				if !laterFields[f] {
					st.Flags = append(st.Flags, FlagChangedOutside)
				}
				laterFields[f] = true
			}
		}
	}
	if exists != recordedExists {
		st.Flags = append(st.Flags, FlagChangedOutside)
	}
	resolution := res[ref]
	st.Resolution = resolution
	if resolution == ResolveSkip {
		keepStep(st, "", "Left as it is because you chose to skip it.", false)
		return st, nil
	}
	isMoneyObj := isMoney(r.object)
	// Files and stored objects come back from a copy or an old version. The
	// content that is wanted has to exist somewhere.
	kept := func(want Row) (bool, error) {
		k, ok := api.(keeper)
		if !ok || want == nil {
			return true, nil
		}
		why, err := k.Kept(ctx, r.object, r.id, want)
		if err != nil || why == "" {
			return err == nil, err
		}
		keepStep(st, FlagNoCopy, "It cannot be put back: "+why, false)
		p.CannotUndo = append(p.CannotUndo, ref+": "+why)
		return false, nil
	}
	// A folder or a bucket has one place for each name, so a person can
	// choose what stood there before instead of what stands there now.
	replaces := kindRules[c.Src.Kind].sameIDs && resolution == ResolveOriginal
	switch {
	case target == nil: // the agent created it
		switch {
		case !exists:
			keepStep(st, "", "Added by the agent and already gone; nothing to do.", false)
		case isMoneyObj:
			amt, cur, _ := c.moneyOf(r.object, current)
			word, did := moneyWord(r.object), "refunded"
			if r.object == ObjectCharges {
				did = "charged"
			}
			keepStep(st, FlagMoney, "A "+word+" the agent made. Kestiro never reverses payments; a task was created for you.", false)
			p.OwnerTasks = append(p.OwnerTasks, OwnerTask{Kind: "review_payment", Table: r.object, Ref: ref, AmountMinor: amt, Currency: cur,
				Text: fmt.Sprintf("The agent %s %s (%s). Kestiro does not move money: check with the customer and your payment provider whether it should stand.", did, c.formatMoney(amt, cur), ref)})
		case r.object == ObjectOrders && c.orderPaid(current):
			amt, cur, _ := c.moneyOf(r.object, current)
			keepStep(st, FlagMoney, "Added by the agent, but the customer has paid for it, so it stays. A task was created for you.", false)
			p.OwnerTasks = append(p.OwnerTasks, OwnerTask{Kind: "review_payment", Table: r.object, Ref: ref, AmountMinor: amt, Currency: cur,
				Customer: customerOf(r.object, r.id, current),
				Text:     fmt.Sprintf("Order %s was created by the agent and the customer paid %s. Kestiro left it in place: decide whether to fulfil it or refund it yourself.", r.id, c.formatMoney(amt, cur))})
		case c.Src.Kind == StoreStripe && (r.object == ObjectProducts || r.object == ObjectPrices):
			// Stripe keeps what a sale can point to.
			if current["active"] == false {
				keepStep(st, "", "Added by the agent and already switched off; nothing to write.", false)
				break
			}
			st.Kind, st.Write, st.Set, st.Note = StepRestore, true, Row{"active": false}, "Added by the agent; it will be switched off, because Stripe keeps products and prices."
			st.Result = current.Clone()
			st.Result["active"] = false
		case len(laterFields) > 0 && !replaces:
			keepStep(st, FlagInsertedThenChanged, "Added by the agent, then changed by someone else; left in place for you to review.", false)
		default:
			st.Kind, st.Write, st.Note = StepDelete, true, "Added by the agent; it will be removed."
			if c.Src.Kind == StoreWordPress {
				st.Note = "Added by the agent; it will be moved to the site's bin."
			}
			if g, ok := api.(guardian); ok {
				why, err := g.MayDelete(ctx, r.object, r.id)
				if err != nil {
					return nil, err
				}
				if why != "" {
					keepStep(st, FlagInsertedThenChanged, "Added by the agent. It stays: "+why, false)
				}
			}
			if r.object == ObjectOrders || r.object == ObjectProducts {
				st.Note = "Added by the agent; it will be moved to the store's bin."
				if c.Src.Kind == StoreShopify {
					st.Note = "Added by the agent; it will be removed."
				}
			}
		}
	case agentAfter == nil: // the agent deleted it
		if ok, err := kept(target); err != nil || !ok {
			return st, err
		}
		switch {
		case exists && replaces:
			st.Kind, st.Write, st.Set, st.Note = StepRestore, true, Row{}, "Replaced with what was there before the agent, as you chose."
			result := current.Clone()
			for _, f := range changedFields(stripVolatile(target), stripVolatile(current)) {
				if storeFieldUse(c.Src.Kind, r.object, f, current) == fieldWritable {
					st.Set[f], result[f] = target[f], target[f]
				}
			}
			st.Result = result
			if len(st.Set) == 0 {
				keepStep(st, "", "Already as it was before the agent; nothing to write.", false)
			}
		case exists:
			keepStep(st, FlagRecreatedLater, "Deleted by the agent and since put back by someone else; left as it is.", false)
		case isMoneyObj:
			amt, cur, _ := c.moneyOf(r.object, target)
			keepStep(st, FlagMoney, "A "+moneyWord(r.object)+" record the agent removed. Kestiro does not recreate payment records; a task was created for you.", false)
			p.OwnerTasks = append(p.OwnerTasks, OwnerTask{Kind: "payment_record_removed", Table: r.object, Ref: ref, AmountMinor: amt, Currency: cur,
				Text: fmt.Sprintf("The agent removed the record of "+moneyWord(r.object)+" %s (%s). Check your payment provider and record it again if needed.", ref, c.formatMoney(amt, cur))})
		default:
			st.Kind, st.Write, st.Set, st.Result = StepReinsert, true, writable(target), target
			st.Note = "Deleted by the agent; it will be put back (the store gives it a new number)."
			switch {
			case kindRules[c.Src.Kind].sameIDs:
				st.Note = "Deleted by the agent; it will be put back."
			case c.Src.Kind == StoreWordPress:
				st.Note = "Deleted by the agent; it will be put back from the site's bin with its own number, or as a new one with a new number if the bin was emptied."
			case !c.Src.Kind.IsShop():
				st.Note = "Deleted by the agent; it will be put back with a new number."
			}
			if c.Src.Kind == StoreWooCommerce && (r.object == ObjectOrders || r.object == ObjectProducts) {
				st.Note = "Deleted by the agent; it will be put back from the store's bin with its own number, or as a new one with a new number if the bin was emptied."
			}
			for _, f := range storeUnique[r.object] {
				v, _ := target[f].(string)
				if v == "" {
					continue
				}
				for other := range unique[r.object+"\x00"+f+"\x00"+strings.ToLower(v)] {
					if other != r.id {
						st.Kind, st.Write, st.Set, st.Result = StepConflict, false, nil, nil
						st.Flags = append(st.Flags, FlagUniqueCollision)
						st.Blocking = true
						st.Note = fmt.Sprintf("Cannot put it back: %s/%s already uses %s %q. Resolve that first, or skip this object.", r.object, other, f, v)
					}
				}
			}
			if r.object == ObjectOrders && c.orderPaid(target) {
				amt, cur, _ := c.moneyOf(r.object, target)
				st.Flags = append(st.Flags, FlagMoney)
				p.OwnerTasks = append(p.OwnerTasks, OwnerTask{Kind: "review_payment", Table: r.object, Ref: ref, AmountMinor: amt, Currency: cur,
					Customer: customerOf(r.object, r.id, target),
					Text:     fmt.Sprintf("Paid order %s (%s) was deleted by the agent and is put back. Kestiro does not take payment again: check the payment is linked to it.", r.id, c.formatMoney(amt, cur))})
			}
		}
	default: // the agent changed it
		if ok, err := kept(target); err != nil || !ok {
			return st, err
		}
		if !exists && replaces {
			st.Kind, st.Write, st.Set, st.Result = StepReinsert, true, writable(target), target
			st.Note = "Put back as it was before the agent, as you chose."
			break
		}
		if !exists {
			keepStep(st, FlagDeletedLater, "Deleted by someone after the agent changed it; left as it is.", false)
			break
		}
		agentFields := agentFieldsOf(r.session)
		for f := range agentFields {
			if storeFieldUse(c.Src.Kind, r.object, f, current) == fieldDerived {
				delete(agentFields, f)
			}
		}
		if isMoneyObj {
			amt, cur, _ := c.moneyOf(r.object, current)
			keepStep(st, FlagMoney, "A "+moneyWord(r.object)+" the agent changed. Kestiro never changes payments; a task was created for you.", false)
			p.OwnerTasks = append(p.OwnerTasks, OwnerTask{Kind: "review_payment", Table: r.object, Ref: ref, AmountMinor: amt, Currency: cur,
				Text: fmt.Sprintf("The agent changed "+moneyWord(r.object)+" %s (%s). Check it with your payment provider.", ref, c.formatMoney(amt, cur))})
			break
		}
		set := Row{}
		conflict := false
		var fixed []string
		for _, f := range sortedKeys(agentFields) {
			fv := FieldView{Field: f, Original: target[f], Agent: agentAfter[f], Current: current[f], Later: laterFields[f]}
			var want any
			write := false
			merged := false
			if m, ok := api.(merger); ok && fv.Later && resolution == "" && res[FieldChoice(ref, f)] == "" {
				want, merged = m.Merge(ctx, r.object, r.id, f, agentAfter[f], current[f], target[f])
			}
			if !fv.Later {
				fv.Choice, want, write = "restore", target[f], true
			} else if merged {
				fv.Choice, write = "merged", true
			} else {
				conflict = true
				switch fieldChoice(res, ref, f) {
				case ResolveOriginal:
					fv.Choice, want, write = "original", target[f], true
				case ResolveAgent:
					fv.Choice, want, write = "agent", agentAfter[f], true
				default:
					fv.Choice = "keep"
				}
			}
			if write && !valueEqual(want, current[f]) {
				if storeFieldUse(c.Src.Kind, r.object, f, current) == fieldFixed || cannotEmpty(c.Src.Kind, f, target[f]) {
					fv.Choice = "keep"
					fixed = append(fixed, f)
					st.Flags = append(st.Flags, "read_only_field")
				} else {
					set[f] = want
				}
			}
			st.Fields = append(st.Fields, fv)
		}
		switch {
		case conflict:
			st.Kind = StepConflict
			st.Note = "Someone changed the same field after the agent; the current value is kept unless you choose otherwise."
			if chosen := chosenNote(st.Fields); chosen != "" {
				st.Note = "Someone changed the same field after the agent; " + chosen
			}
		case len(laterFields) > 0:
			st.Kind, st.Note = StepMerge, "The agent's fields are restored; later changes by others are kept."
		default:
			st.Kind, st.Note = StepRestore, "Restored to how it was before the agent."
		}
		if len(set) > 0 {
			st.Write, st.Set = true, set
			result := current.Clone()
			for k, v := range set {
				result[k] = v
			}
			st.Result = result
		} else if st.Kind != StepConflict {
			st.Note = "Already as it was before the agent; nothing to write."
			if len(fixed) > 0 {
				st.Note = ""
			}
		}
		if len(fixed) > 0 {
			st.Note = strings.TrimSpace(st.Note + fmt.Sprintf(" %s does not let anyone put back: %s. Check that yourself in the store.", c.Src.Kind.Label(), strings.Join(fixed, ", ")))
		}
		if r.object == ObjectOrders && st.Write && c.orderPaid(current) {
			now, cur, ok1 := c.moneyOf(r.object, current)
			after, _, ok2 := c.moneyOf(r.object, st.Result)
			if ok1 && ok2 && now != after {
				st.Flags = append(st.Flags, FlagMoney)
				diff := after - now
				verb := "charge the customer"
				if diff < 0 {
					verb = "refund the customer"
				}
				p.OwnerTasks = append(p.OwnerTasks, OwnerTask{Kind: "refund_or_charge", Table: r.object, Ref: ref, AmountMinor: abs64(diff), Currency: cur,
					Customer: customerOf(r.object, r.id, current),
					Text: fmt.Sprintf("Order %s goes from %s to %s, but the customer paid %s. Kestiro does not move money: %s %s yourself if that is right.",
						r.id, c.formatMoney(now, cur), c.formatMoney(after, cur), c.formatMoney(now, cur), verb, c.formatMoney(abs64(diff), cur))})
			}
		}
	}
	if !st.Write && st.Kind == "" {
		st.Kind = StepKeep
	}
	var flags []string
	for _, f := range st.Flags {
		if f != "" {
			flags = append(flags, f)
		}
	}
	st.Flags = uniqSorted(flags)
	return st, nil
}

// orderStoreSteps: removals first (orders before what they refer to),
// then updates, then objects put back (customers before orders).
func orderStoreSteps(p *Plan) {
	phase := func(s *Step) int {
		switch s.Kind {
		case StepDelete:
			return 0
		case StepReinsert:
			return 2
		}
		for _, f := range storeLinks {
			if s.Set[f] != nil && s.Set["sku"] == nil {
				return 3 // what it names may have to be put back first
			}
		}
		if s.Table == ObjectOrders && s.Set["line_items"] != nil {
			return 3
		}
		return 1
	}
	// What is inside a folder goes before the folder, and comes back after it.
	inside := p.Engine == Engine(StoreFiles)
	sort.SliceStable(p.Steps, func(i, j int) bool {
		a, b := &p.Steps[i], &p.Steps[j]
		if inside && phase(a) == 0 && phase(b) == 0 {
			return compareIDs(idString(a.Key["id"]), idString(b.Key["id"])) > 0
		}
		if inside && phase(a) == 2 && phase(b) == 2 {
			return restoreOrder(idString(a.Key["id"])) < restoreOrder(idString(b.Key["id"]))
		}
		if pa, pb := phase(a), phase(b); pa != pb {
			return pa < pb
		}
		ra, rb := objectRank[a.Table], objectRank[b.Table]
		if phase(a) == 0 {
			ra, rb = -ra, -rb
		}
		if ra != rb {
			return ra < rb
		}
		return compareIDs(idString(a.Key["id"]), idString(b.Key["id"])) < 0
	})
	for i := range p.Steps {
		p.Steps[i].Seq = i + 1
	}
}

// batchSteps turns the plan's writes into store operations.
func batchSteps(p *Plan) []BatchStep {
	var out []BatchStep
	for _, s := range p.Steps {
		if !s.Write {
			continue
		}
		id := idString(s.Key["id"])
		switch s.Kind {
		case StepDelete:
			out = append(out, BatchStep{Seq: s.Seq, Object: s.Table, ID: id, Op: BatchDelete, Before: s.Current})
		case StepReinsert:
			// The old id lets a store with a bin (WooCommerce) restore the
			// object itself, keeping its number; connectors never send it
			// as a field of a new object.
			fields := s.Set.Clone()
			if fields == nil {
				fields = Row{}
			}
			fields["id"] = s.Key["id"]
			out = append(out, BatchStep{Seq: s.Seq, Object: s.Table, ID: id, Op: BatchCreate, Fields: fields, Before: s.Original})
		default:
			before := Row{}
			for k := range s.Set {
				before[k] = s.Current[k]
			}
			out = append(out, BatchStep{Seq: s.Seq, Object: s.Table, ID: id, Op: BatchUpdate, Fields: s.Set, Before: before})
		}
	}
	return out
}

// ---------------------------------------------------------------- apply

// ProposeStore is the learned Guard rule for a store recovery (REC-013):
// writes by the agent to the same kinds of store object need approval.
func ProposeStore(p *Plan, agent, recoveryID string) *RuleProposal {
	if p.Engine == Engine(StoreFiles) {
		return nil // asking before every file an agent writes helps nobody
	}
	rp := Propose(p, agent, recoveryID)
	var tools []string
	for _, a := range p.Activity {
		tools = append(tools, "*"+singular(a.Table)+"*")
	}
	sort.Strings(tools)
	who := "an agent"
	if agent != "" {
		who = agent
	}
	when := map[string]any{"kind": "write", "tool": tools}
	if agent != "" {
		when["agent"] = agent
	}
	msg := fmt.Sprintf("This kind of store change by %s had to be recovered before (recovery %s), so a person must approve it.", who, recoveryID)
	doc := map[string]any{"version": 1, "rules": []map[string]any{{
		"id": rp.ID, "description": fmt.Sprintf("Learned from recovery %s: ask a person before %s changes %s in %s again.", recoveryID, who, objectsText(p), p.Engine.Label()),
		"when": when, "then": map[string]any{"require_approval": map[string]any{"message": msg}},
	}}}
	b, _ := yaml.Marshal(doc)
	rp.YAML = "# Suggested by Kestiro after a recovery. Review it, then add it to your Guard policy.\n" + string(b)
	subject := "An agent"
	if agent != "" {
		subject = "Agent " + agent
	}
	rp.Reason = fmt.Sprintf("%s changed %s in %s and the changes had to be recovered.", subject, objectsText(p), p.Engine.Label())
	return rp
}

func objectsText(p *Plan) string {
	var t []string
	for _, a := range p.Activity {
		t = append(t, a.Table)
	}
	return strings.Join(t, ", ")
}

// Apply runs a store recovery: it plans again from the store's current
// state and refuses when the digest differs from the approved preview,
// checks approval, then writes the plan as a resumable batch, reads every
// object back, runs the checks and, when anything fails, reverses every
// step and marks the recovery failed.
func (c *StoreCapture) Apply(ctx context.Context, api StoreAPI, sessions []string, o ApplyOptions) (*Recovery, error) {
	plan, err := c.buildPlan(ctx, api, sessions, o.Resolutions)
	if err != nil {
		return nil, err
	}
	if d := strings.ToLower(strings.TrimSpace(o.Digest)); len(d) < 12 || !strings.HasPrefix(plan.Digest, d) {
		return nil, ErrPlanChanged
	}
	if plan.Blocked {
		return nil, fmt.Errorf("%w: %s", ErrBlocked, strings.Join(plan.BlockReasons, "; "))
	}
	env := o.Env
	if env == "" {
		env = c.Src.Env
	}
	dec := ApprovalDecision(plan, o.Autonomy, env)
	if dec.Outcome == autonomy.OutcomeRefused {
		return nil, fmt.Errorf("recovery refused: %s", strings.Join(dec.Reasons, " "))
	}
	if !dec.Outcome.Runs() && strings.TrimSpace(o.ApprovedBy) == "" {
		return nil, fmt.Errorf("%w (%s)", ErrApprovalRequired, strings.Join(dec.Reasons, " "))
	}
	id := o.RecoveryID
	if id == "" {
		id = core.NewID("rec")
	}
	steps := batchSteps(plan)
	rec := &Recovery{ID: id, Source: c.Src.Name, Sessions: plan.Sessions, Status: StatusApplied, Digest: plan.Digest,
		ApprovedBy: o.ApprovedBy, ApprovalRef: o.ApprovalRef, CreatedAt: c.now(), Plan: plan}
	if err := c.saveRecovery(ctx, rec, steps, true); err != nil {
		return nil, err
	}
	return c.run(ctx, api, rec, steps, o.Agent)
}

// ErrReverseStopped means the store stopped answering while a failed
// recovery was reversed; resuming it reverses the rest.
var ErrReverseStopped = errors.New("the recovery failed, and it stopped while its steps were reversed")

// ErrUndoStopped means the store stopped answering during an undo; undoing
// again reverses the rest.
var ErrUndoStopped = errors.New("the undo stopped before its end; run the undo again to reverse the rest")

// Resume continues a store recovery that stopped because the store did not
// answer. Steps the journal confirms are not sent again. A failed recovery
// whose steps are not all reversed yet is reversed to the end.
func (c *StoreCapture) Resume(ctx context.Context, api StoreAPI, recoveryID, agent string) (*Recovery, error) {
	rec, steps, err := c.loadRecovery(ctx, recoveryID)
	if err != nil {
		return nil, err
	}
	if rec.Status == StatusFailed {
		done, err := c.reverseRest(ctx, api, rec, steps)
		if err == nil && !done {
			err = fmt.Errorf("recovery %s is %s and every step is reversed, so there is nothing to continue", rec.ID, strings.ToLower(rec.Status.Label()))
			rec = nil
		}
		return rec, err
	}
	if rec.Status != StatusApplied {
		return nil, fmt.Errorf("recovery %s is %s, so there is nothing to continue", recoveryID, strings.ToLower(rec.Status.Label()))
	}
	return c.run(ctx, api, rec, steps, agent)
}

// FinishReversing reverses what is left of a failed recovery, before the
// same sessions are recovered again.
func (c *StoreCapture) FinishReversing(ctx context.Context, api StoreAPI, recoveryID string) error {
	rec, steps, err := c.loadRecovery(ctx, recoveryID)
	if err == nil && rec.Status == StatusFailed {
		_, err = c.reverseRest(ctx, api, rec, steps)
	}
	return err
}

// reverseStopped is a failed recovery's reason while steps are left.
const reverseStopped = "There was no answer while the steps were reversed, so some of them still stand. Continue the recovery to reverse the rest."

// reverseRest finishes reversing a failed recovery when the store stopped
// answering in the middle of that. It reports whether anything was left.
func (c *StoreCapture) reverseRest(ctx context.Context, api StoreAPI, rec *Recovery, steps []BatchStep) (bool, error) {
	j := c.l.Journal()
	entries, err := j.Load(ctx, rec.ID)
	if err != nil || !unfinished(entries) {
		return false, err
	}
	res, err := CompensateBatch(ctx, api, j, rec.ID, steps)
	if err != nil {
		return true, fmt.Errorf("%w (%v)", ErrReverseStopped, err)
	}
	rec.Reasons = append(slices.DeleteFunc(rec.Reasons, func(s string) bool { return s == reverseStopped }), res.Reasons...)
	rec.Incomplete = res.Incomplete
	if err := c.saveRecovery(ctx, rec, steps, false); err != nil {
		return true, err
	}
	return true, c.l.RecordRecovery(ctx, rec)
}

func (c *StoreCapture) run(ctx context.Context, api StoreAPI, rec *Recovery, steps []BatchStep, agent string) (*Recovery, error) {
	j := c.l.Journal()
	var written []StoreWritten
	verify := func(ctx context.Context) []string {
		var problems []string
		entries, err := j.Load(ctx, rec.ID)
		if err != nil {
			return []string{"could not read the recovery's progress: " + err.Error()}
		}
		written = written[:0]
		for _, s := range steps {
			id := s.ID
			if s.Op == BatchCreate {
				id = entries[s.Seq].ResultID
			}
			row, ok, err := api.Get(ctx, s.Object, id)
			if err != nil {
				problems = append(problems, fmt.Sprintf("Could not read %s/%s back: %v", s.Object, id, err))
				continue
			}
			written = append(written, StoreWritten{Object: s.Object, ID: id, Row: row, Exists: ok})
			switch s.Op {
			case BatchDelete:
				if ok {
					problems = append(problems, fmt.Sprintf("%s/%s is still there after it was removed.", s.Object, id))
				}
			case BatchCreate:
				if !ok {
					problems = append(problems, fmt.Sprintf("The %s put back as %q cannot be found.", singular(s.Object), id))
				}
			case BatchUpdate:
				if !ok {
					problems = append(problems, fmt.Sprintf("%s/%s disappeared during the recovery.", s.Object, id))
					continue
				}
				wrote := renumber(steps, entries, s)
				for _, f := range sortedKeys(wrote) {
					if !storeSame(row[f], wrote[f]) {
						problems = append(problems, fmt.Sprintf("%s/%s: %s is %s, the plan wrote %s.", s.Object, id, f, displayValue(row[f]), displayValue(wrote[f])))
					}
				}
			}
		}
		checks := c.Checks
		if checks == nil {
			checks = DefaultStoreChecks
		}
		for _, ck := range checks {
			for _, msg := range ck.Run(ctx, api, written) {
				problems = append(problems, ck.Name+": "+msg)
				rec.Checks = append(rec.Checks, CheckResult{Name: ck.Name, Passed: false})
			}
		}
		return problems
	}
	res, err := ApplyStore(ctx, api, j, rec.ID, steps, verify)
	if errors.Is(err, ErrBatchStopped) {
		rec.Reasons = []string{err.Error()}
		_ = c.saveRecovery(ctx, rec, steps, false)
		return rec, err
	}
	if res != nil {
		rec.Status = res.Status
		rec.Reasons, rec.Incomplete = res.Reasons, res.Incomplete
	}
	if err == nil {
		at := c.now()
		rec.AppliedAt = &at
		rec.Proposal = ProposeStore(rec.Plan, agent, rec.ID)
	} else {
		rec.Status = StatusFailed
		if entries, jerr := j.Load(ctx, rec.ID); jerr == nil && !errors.Is(err, ErrVerifyFailed) && !errors.Is(err, ErrStoreRefused) && unfinished(entries) {
			rec.Reasons = append(rec.Reasons, reverseStopped)
			err = fmt.Errorf("%w (%v)", ErrReverseStopped, err)
		} else if len(rec.Reasons) == 0 {
			rec.Reasons = []string{err.Error()}
		}
	}
	// Record what Kestiro wrote as its own change, so the store's webhooks
	// for these writes are not mistaken for a person's edits.
	if rec.Status == StatusVerified {
		for i, w := range written {
			if oerr := c.recordOwnWrite(ctx, rec.ID, steps[i], w.ID, w.Row, w.Exists, rec.CreatedAt); oerr != nil {
				return rec, oerr
			}
		}
	}
	if serr := c.saveRecovery(ctx, rec, steps, false); serr != nil && err == nil {
		err = serr
	}
	if lerr := c.l.RecordRecovery(ctx, rec); lerr != nil && err == nil {
		err = lerr
	}
	return rec, err
}

// changedSince lists the objects of a recovery that no longer hold what it
// wrote.
func (c *StoreCapture) changedSince(ctx context.Context, api StoreAPI, rec *Recovery, steps []BatchStep) ([]string, error) {
	entries, err := c.l.Journal().Load(ctx, rec.ID)
	if err != nil {
		return nil, err
	}
	var changed []string
	for _, s := range steps {
		if entries[s.Seq].State == JournalCompensated {
			continue // an undo that stopped halfway already reversed it
		}
		id := s.ID
		if s.Op == BatchCreate {
			id = entries[s.Seq].ResultID
		}
		row, ok, err := api.Get(ctx, s.Object, id)
		if err != nil {
			return nil, err
		}
		switch s.Op {
		case BatchDelete:
			if ok {
				changed = append(changed, s.Object+"/"+id)
			}
		case BatchCreate:
			if !ok {
				changed = append(changed, s.Object+"/"+id)
				continue
			}
			// Compare with the state read back right after the recovery.
			was, err := c.recordedRow(ctx, s.Object, id, rec.ID)
			if err != nil {
				return nil, err
			}
			for _, f := range changedFields(stripVolatile(was), stripVolatile(row)) {
				if storeFieldUse(c.Src.Kind, s.Object, f, row) != fieldDerived {
					changed = append(changed, s.Object+"/"+id)
					break
				}
			}
		case BatchUpdate:
			if !ok {
				changed = append(changed, s.Object+"/"+id)
				continue
			}
			for f, v := range renumber(steps, entries, s) {
				if !storeSame(row[f], v) {
					changed = append(changed, s.Object+"/"+id)
					break
				}
			}
		}
	}
	return uniqSorted(changed), nil
}

// VerifyRecovery reads what a recovery wrote again (REC-012).
func (c *StoreCapture) VerifyRecovery(ctx context.Context, api StoreAPI, recoveryID string) (*VerifyReport, error) {
	rec, steps, err := c.loadRecovery(ctx, recoveryID)
	if err != nil {
		return nil, err
	}
	rep := &VerifyReport{RecoveryID: rec.ID, Status: rec.Status}
	if rec.Status != StatusVerified {
		rep.OK = rec.Status == StatusUndone
		return rep, nil
	}
	if rep.Changed, err = c.changedSince(ctx, api, rec, steps); err != nil {
		return nil, err
	}
	rep.OK = len(rep.Changed) == 0
	rep.Checksum = rep.OK
	return rep, nil
}

// Undo reverses a verified store recovery (REC-006). It refuses when any
// object it wrote changed since, so it never overwrites later work.
func (c *StoreCapture) Undo(ctx context.Context, api StoreAPI, recoveryID string, o UndoOptions) (*Recovery, error) {
	if strings.TrimSpace(o.ApprovedBy) == "" {
		return nil, ErrApprovalRequired
	}
	rec, steps, err := c.loadRecovery(ctx, recoveryID)
	if err != nil {
		return nil, err
	}
	if rec.Status != StatusVerified {
		return nil, fmt.Errorf("recovery %s is %s; only a completed recovery can be undone", recoveryID, strings.ToLower(rec.Status.Label()))
	}
	if err := c.MayUndo(ctx, rec); err != nil {
		return nil, err
	}
	days := c.Src.RetentionDays
	if days <= 0 {
		days = 30
	}
	if c.now().Sub(rec.CreatedAt) > time.Duration(days)*24*time.Hour {
		return nil, ErrUndoWindowOver
	}
	j := c.l.Journal()
	entries, err := j.Load(ctx, rec.ID)
	if err != nil {
		return nil, err
	}
	changed, err := c.changedSince(ctx, api, rec, steps)
	if err != nil {
		return nil, err
	}
	if fo, ok := api.(*Folder); ok {
		changed = append(changed, fo.inUse(steps)...)
	}
	if len(changed) > 0 {
		return nil, fmt.Errorf("%w (%s)", ErrChangedSince, strings.Join(changed, ", "))
	}
	began := c.now()
	res, err := CompensateBatch(ctx, api, j, rec.ID, steps)
	if err != nil {
		return nil, fmt.Errorf("%w (%v)", ErrUndoStopped, err)
	}
	now := c.now()
	rec.Status, rec.UndoneAt = StatusUndone, &now
	if res != nil {
		rec.Reasons, rec.Incomplete = res.Reasons, res.Incomplete
	}
	if entries, err = j.Load(ctx, rec.ID); err != nil {
		return nil, err
	}
	// Record the undo's writes as Kestiro's own.
	for _, s := range steps {
		id := s.ID
		if s.Op == BatchCreate {
			id = entries[s.Seq].ResultID
		}
		row, ok, err := api.Get(ctx, s.Object, id)
		if err != nil {
			return nil, err
		}
		if s.Op == BatchDelete && !ok {
			// What the agent added is back under a new number. It is still
			// the agent's, so the next recovery removes it again.
			if err := c.recordBack(ctx, api, rec, s, entries[s.Seq].ResultID); err != nil {
				return nil, err
			}
			continue
		}
		if err := c.recordOwnWrite(ctx, rec.ID+"-undo", s, id, row, ok, began); err != nil {
			return nil, err
		}
	}
	if err := c.saveRecovery(ctx, rec, steps, false); err != nil {
		return nil, err
	}
	return rec, c.l.RecordRecovery(ctx, rec)
}

func (c *StoreCapture) recordBack(ctx context.Context, api StoreAPI, rec *Recovery, s BatchStep, id string) error {
	if id == "" || id == s.ID {
		return nil
	}
	row, ok, err := api.Get(ctx, s.Object, id)
	if err != nil || !ok {
		return err
	}
	by, err := c.Changes(ctx, StoreChangeFilter{Sessions: rec.Sessions, Object: s.Object, ID: s.ID})
	if err != nil || len(by) == 0 {
		return err
	}
	return c.RecordAgentWrite(ctx, by[0].SessionID, s.Object, id, nil, row, false)
}

func (c *StoreCapture) saveRecovery(ctx context.Context, rec *Recovery, steps []BatchStep, create bool) error {
	planJSON, err := json.Marshal(rec.Plan)
	if err != nil {
		return err
	}
	stepsJSON, err := json.Marshal(steps)
	if err != nil {
		return err
	}
	ps, err := c.l.seal(string(planJSON))
	if err != nil {
		return err
	}
	ss, err := c.l.seal(string(stepsJSON))
	if err != nil {
		return err
	}
	sess, _ := json.Marshal(rec.Sessions)
	reasons, _ := json.Marshal(rec.Reasons)
	now := c.now().Format(timeFormat)
	var undone any
	if rec.UndoneAt != nil {
		undone = rec.UndoneAt.UTC().Format(timeFormat)
	}
	if create {
		_, err = c.l.db.ExecContext(ctx, `INSERT INTO rewind_store_recoveries(id, source, sessions, status, digest, plan_sealed, steps_sealed, approved_by, reasons, created_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?)`, rec.ID, rec.Source, string(sess), string(rec.Status), rec.Digest, ps, ss, rec.ApprovedBy, string(reasons),
			rec.CreatedAt.UTC().Format(timeFormat), now)
		if err != nil {
			return fmt.Errorf("record store recovery: %w", err)
		}
		return c.l.RecordRecovery(ctx, rec)
	}
	_, err = c.l.db.ExecContext(ctx, `UPDATE rewind_store_recoveries SET status=?, reasons=?, updated_at=?, undone_at=? WHERE id=?`,
		string(rec.Status), string(reasons), now, undone, rec.ID)
	return err
}

func (c *StoreCapture) loadRecovery(ctx context.Context, id string) (*Recovery, []BatchStep, error) {
	var src, sess, status, digest, ps, ss, created string
	var by, reasons, undone sql.NullString
	err := c.l.db.QueryRowContext(ctx, `SELECT source, sessions, status, digest, plan_sealed, steps_sealed, approved_by, reasons, created_at, undone_at
		FROM rewind_store_recoveries WHERE id=?`, id).Scan(&src, &sess, &status, &digest, &ps, &ss, &by, &reasons, &created, &undone)
	if err == sql.ErrNoRows || (err == nil && src != c.Src.Name) {
		return nil, nil, ErrRecoveryNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	rec := &Recovery{ID: id, Source: src, Status: Status(status), Digest: digest, ApprovedBy: nullString(by), CreatedAt: parseTimeText(created)}
	_ = json.Unmarshal([]byte(sess), &rec.Sessions)
	if reasons.Valid {
		_ = json.Unmarshal([]byte(reasons.String), &rec.Reasons)
	}
	if t := parseTimeText(nullString(undone)); !t.IsZero() {
		rec.UndoneAt = &t
	}
	planText, err := c.l.open(ps)
	if err != nil {
		return nil, nil, err
	}
	if err := decodeInto([]byte(planText), &rec.Plan); err != nil {
		return nil, nil, err
	}
	stepsText, err := c.l.open(ss)
	if err != nil {
		return nil, nil, err
	}
	var steps []BatchStep
	if err := decodeInto([]byte(stepsText), &steps); err != nil {
		return nil, nil, err
	}
	return rec, steps, nil
}

// StoreRecovery returns a store recovery with its plan.
func (c *StoreCapture) StoreRecovery(ctx context.Context, id string) (*Recovery, error) {
	rec, _, err := c.loadRecovery(ctx, id)
	return rec, err
}

// recordedRow is the state Kestiro recorded for an object as part of a
// recovery (session = recovery id).
func (c *StoreCapture) recordedRow(ctx context.Context, object, id, session string) (Row, error) {
	if c.Src.Kind == StoreFiles {
		row, _, _, err := c.lastSeen(ctx, c.l.db, object, id)
		return row, err
	}
	var sealed sql.NullString
	err := c.l.db.QueryRowContext(ctx, `SELECT after_sealed FROM rewind_store_changes WHERE source=? AND object=? AND object_id=? AND session_id=? ORDER BY id DESC LIMIT 1`,
		c.Src.Name, object, id, session).Scan(&sealed)
	if err == sql.ErrNoRows {
		// Nothing recorded means the state never differed from what
		// capture had already seen; compare with that.
		err = c.l.db.QueryRowContext(ctx, `SELECT data_sealed FROM rewind_store_rows WHERE source=? AND object=? AND object_id=?`,
			c.Src.Name, object, id).Scan(&sealed)
		if err == sql.ErrNoRows {
			return nil, nil
		}
	}
	if err != nil {
		return nil, err
	}
	return c.openRow(sealed)
}

func decodeInto(b []byte, v any) error {
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	return dec.Decode(v)
}
