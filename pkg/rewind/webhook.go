// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("rewind", 9, `
CREATE TABLE rewind_store_webhooks(
	source TEXT NOT NULL,
	delivery_id TEXT NOT NULL,
	object TEXT NOT NULL DEFAULT '',
	object_id TEXT NOT NULL DEFAULT '',
	triggered_at TEXT NOT NULL DEFAULT '',
	received_at TEXT NOT NULL,
	PRIMARY KEY(source, delivery_id)
);
CREATE INDEX rewind_store_webhooks_obj ON rewind_store_webhooks(source, object, object_id, triggered_at);
`)
}

// webhookMeta is the delivery id and time a store puts on a webhook, used
// to drop a replay and to ignore a delivery that arrived after a newer one.
type webhookMeta struct {
	DeliveryID  string
	TriggeredAt time.Time
	Object      string
	ID          string
}

func readWebhookMeta(kind StoreKind, h http.Header, body []byte) webhookMeta {
	var m webhookMeta
	switch kind {
	case StoreShopify:
		m.DeliveryID = strings.TrimSpace(h.Get("X-Shopify-Webhook-Id"))
		m.TriggeredAt = parseWebhookTime(h.Get("X-Shopify-Triggered-At"))
	case StoreWooCommerce:
		m.DeliveryID = strings.TrimSpace(h.Get("X-WC-Webhook-Delivery-ID"))
		if m.DeliveryID == "" {
			m.DeliveryID = strings.TrimSpace(h.Get("X-WC-Webhook-ID"))
		}
	case StoreStripe:
		var e struct {
			ID      string `json:"id"`
			Created int64  `json:"created"`
		}
		if json.Unmarshal(body, &e) == nil {
			m.DeliveryID = e.ID
			if e.Created > 0 {
				m.TriggeredAt = time.Unix(e.Created, 0).UTC()
			}
		}
	}
	return m
}

func parseWebhookTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
		return time.Unix(n, 0).UTC()
	}
	return time.Time{}
}

// seenWebhook reports a replay (this delivery was already recorded) or an
// older delivery for the same object than one already applied.
func (c *StoreCapture) seenWebhook(ctx context.Context, m webhookMeta) (replay, older bool, err error) {
	if m.DeliveryID == "" {
		return false, false, nil
	}
	var n int
	err = c.l.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rewind_store_webhooks WHERE source=? AND delivery_id=?`, c.Src.Name, m.DeliveryID).Scan(&n)
	if err != nil {
		return false, false, err
	}
	if n > 0 {
		return true, false, nil
	}
	if m.Object == "" || m.ID == "" || m.TriggeredAt.IsZero() {
		return false, false, nil
	}
	var last sql.NullString
	err = c.l.db.QueryRowContext(ctx, `SELECT MAX(triggered_at) FROM rewind_store_webhooks WHERE source=? AND object=? AND object_id=? AND triggered_at<>''`,
		c.Src.Name, m.Object, m.ID).Scan(&last)
	if err != nil {
		return false, false, err
	}
	if last.Valid && last.String != "" && parseTimeText(last.String).After(m.TriggeredAt) {
		return false, true, nil
	}
	return false, false, nil
}

func (c *StoreCapture) noteWebhook(ctx context.Context, m webhookMeta) error {
	if m.DeliveryID == "" {
		return nil
	}
	at := ""
	if !m.TriggeredAt.IsZero() {
		at = m.TriggeredAt.UTC().Format(timeFormat)
	}
	_, err := c.l.db.ExecContext(ctx, `INSERT INTO rewind_store_webhooks(source, delivery_id, object, object_id, triggered_at, received_at)
		VALUES (?,?,?,?,?,?) ON CONFLICT(source, delivery_id) DO NOTHING`,
		c.Src.Name, m.DeliveryID, m.Object, m.ID, at, c.now().UTC().Format(timeFormat))
	return err
}

var piiKeys = map[string]bool{
	"email": true, "phone": true, "first_name": true, "last_name": true, "name": true,
	"address1": true, "address2": true, "city": true, "zip": true, "province": true,
	"country": true, "company": true, "note": true, "customer_note": true,
	"default_address": true, "addresses": true, "billing": true, "shipping": true,
	"browser_ip": true, "client_details": true, "contact_email": true,
}

func redactPII(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if piiKeys[strings.ToLower(k)] {
				out[k] = "[redacted]"
				continue
			}
			out[k] = redactPII(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = redactPII(val)
		}
		return out
	default:
		return v
	}
}

func redactRow(r Row) Row {
	if r == nil {
		return nil
	}
	out, _ := redactPII(map[string]any(r)).(map[string]any)
	return Row(out)
}

// RedactCustomer erases personal data of one customer from sealed history.
// Shopify sends this as customers/redact.
func (c *StoreCapture) RedactCustomer(ctx context.Context, customerID string, orderIDs []string) error {
	if customerID == "" {
		return fmt.Errorf("a customer redact needs the customer's id")
	}
	want := map[string]bool{ObjectCustomers + "/" + customerID: true}
	for _, id := range orderIDs {
		if id != "" {
			want[ObjectOrders+"/"+id] = true
		}
	}
	return c.rewriteSealed(ctx, func(object, id string, row Row) bool {
		if want[object+"/"+id] {
			return true
		}
		if object == ObjectOrders && row != nil {
			if idString(row["customer_id"]) == customerID {
				return true
			}
			if m, ok := row["customer"].(map[string]any); ok && idString(m["id"]) == customerID {
				return true
			}
		}
		return false
	}, false)
}

// RedactShop erases sealed history of the whole shop. Shopify sends this as
// shop/redact after the app is uninstalled.
func (c *StoreCapture) RedactShop(ctx context.Context) error {
	return c.rewriteSealed(ctx, func(string, string, Row) bool { return true }, true)
}

func (c *StoreCapture) rewriteSealed(ctx context.Context, match func(object, id string, row Row) bool, drop bool) error {
	tx, err := c.l.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT object, object_id, data_sealed FROM rewind_store_rows WHERE source=?`, c.Src.Name)
	if err != nil {
		return err
	}
	type rec struct {
		object, id, sealed string
	}
	var list []rec
	for rows.Next() {
		var r rec
		if err := rows.Scan(&r.object, &r.id, &r.sealed); err != nil {
			rows.Close()
			return err
		}
		list = append(list, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, r := range list {
		row, err := c.openRow(sql.NullString{String: r.sealed, Valid: r.sealed != ""})
		if err != nil {
			return err
		}
		if !match(r.object, r.id, row) {
			continue
		}
		if drop {
			if _, err := tx.ExecContext(ctx, `DELETE FROM rewind_store_rows WHERE source=? AND object=? AND object_id=?`, c.Src.Name, r.object, r.id); err != nil {
				return err
			}
			continue
		}
		sealed, err := c.sealRow(redactRow(row))
		if err != nil {
			return err
		}
		hash := storeHash(redactRow(row))
		if _, err := tx.ExecContext(ctx, `UPDATE rewind_store_rows SET data_sealed=?, hash=? WHERE source=? AND object=? AND object_id=?`,
			sealed, hash, c.Src.Name, r.object, r.id); err != nil {
			return err
		}
	}
	chs, err := tx.QueryContext(ctx, `SELECT id, object, object_id, before_sealed, after_sealed FROM rewind_store_changes WHERE source=?`, c.Src.Name)
	if err != nil {
		return err
	}
	type ch struct {
		id            int64
		object, oid   string
		before, after sql.NullString
	}
	var changes []ch
	for chs.Next() {
		var x ch
		if err := chs.Scan(&x.id, &x.object, &x.oid, &x.before, &x.after); err != nil {
			chs.Close()
			return err
		}
		changes = append(changes, x)
	}
	chs.Close()
	if err := chs.Err(); err != nil {
		return err
	}
	for _, x := range changes {
		before, err := c.openRow(x.before)
		if err != nil {
			return err
		}
		after, err := c.openRow(x.after)
		if err != nil {
			return err
		}
		row := after
		if row == nil {
			row = before
		}
		if !match(x.object, x.oid, row) && !match(x.object, x.oid, before) {
			continue
		}
		if drop {
			if _, err := tx.ExecContext(ctx, `DELETE FROM rewind_store_changes WHERE id=?`, x.id); err != nil {
				return err
			}
			continue
		}
		bs, err := c.sealRow(redactRow(before))
		if err != nil {
			return err
		}
		as, err := c.sealRow(redactRow(after))
		if err != nil {
			return err
		}
		hash := storeHash(redactRow(after))
		if _, err := tx.ExecContext(ctx, `UPDATE rewind_store_changes SET before_sealed=?, after_sealed=?, after_hash=? WHERE id=?`, bs, as, hash, x.id); err != nil {
			return err
		}
	}
	if drop {
		if _, err := tx.ExecContext(ctx, `DELETE FROM rewind_store_recoveries WHERE source=?`, c.Src.Name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM rewind_store_writes WHERE source=?`, c.Src.Name); err != nil {
			return err
		}
	}
	return tx.Commit()
}
