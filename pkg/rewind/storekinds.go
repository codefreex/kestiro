// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// Shops are not the only places without transactions that an agent can
// damage. Folders, object storage, a WordPress site and a Stripe account are
// recorded, previewed, recovered and undone by the same rules as a shop:
// each is a kind of store with objects of its own.

const (
	// StoreWordPress is a WordPress site: its posts, pages, plugins that are
	// switched on and general settings.
	StoreWordPress StoreKind = "wordpress"
	// StoreStripe is a Stripe account. Payments and refunds are read, never
	// written.
	StoreStripe StoreKind = "stripe"
	// StoreFiles is a folder on this computer.
	StoreFiles StoreKind = "files"
	// StoreBucket is a bucket of S3-compatible object storage.
	StoreBucket StoreKind = "storage"
)

// Objects of these kinds.
const (
	ObjectPosts    = "posts"
	ObjectPages    = "pages"
	ObjectPlugins  = "plugins"
	ObjectSettings = "settings"
	// ObjectPrices and ObjectCharges are Stripe's prices and payments.
	ObjectPrices  = "prices"
	ObjectCharges = "charges"
	// ObjectFiles are files, links and folders; the id is the path.
	ObjectFiles = "files"
	// ObjectObjects are the objects of a bucket; the id is the key.
	ObjectObjects = "objects"
)

type kindTraits struct {
	label string
	// word is what texts call it: "the store".
	word    string
	aliases []string
	objects []string
	// sameIDs says that what is put back keeps its number or name.
	sameIDs bool
	// keepDays is how long history is kept unless a person chose.
	keepDays int
}

var kindRules = map[StoreKind]kindTraits{
	StoreWooCommerce: {label: "WooCommerce", word: "store", aliases: []string{"woo", "wc"}, objects: StoreObjects, keepDays: 30},
	StoreShopify:     {label: "Shopify", word: "store", objects: []string{ObjectCustomers, ObjectOrders, ObjectProducts, ObjectRefunds}, keepDays: 30},
	StoreWordPress:   {label: "WordPress", word: "site", aliases: []string{"wp"}, objects: []string{ObjectPosts, ObjectPages, ObjectPlugins, ObjectSettings}, keepDays: 30},
	StoreStripe:      {label: "Stripe", word: "Stripe account", objects: []string{ObjectCustomers, ObjectProducts, ObjectPrices, ObjectCharges, ObjectRefunds}, keepDays: 30},
	StoreFiles:       {label: "Files", word: "folder", objects: []string{ObjectFiles}, sameIDs: true, keepDays: 14},
	StoreBucket:      {label: "Object storage", word: "storage", aliases: []string{"s3", "bucket", "minio"}, objects: []string{ObjectObjects}, sameIDs: true, keepDays: 14},
}

// Objects are the objects of this kind that are recorded.
func (k StoreKind) Objects() []string { return kindRules[k].objects }

// Word is what texts call a place of this kind, for example "store".
func (k StoreKind) Word() string {
	if w := kindRules[k].word; w != "" {
		return w
	}
	return "store"
}

// Noun is what one recorded thing of this kind is called, as many.
func (k StoreKind) Noun() string {
	if k == StoreFiles {
		return "files"
	}
	return "objects"
}

// IsShop reports whether customers buy there.
func (k StoreKind) IsShop() bool { return k == StoreWooCommerce || k == StoreShopify }

func parseKind(s string) (StoreKind, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	for k, t := range kindRules {
		if s == string(k) {
			return k, true
		}
		for _, a := range t.aliases {
			if s == a {
				return k, true
			}
		}
	}
	return "", false
}

func knownObject(object string) bool {
	for _, t := range kindRules {
		for _, o := range t.objects {
			if o == object {
				return true
			}
		}
	}
	return false
}

// checkAddress checks where a source says it is.
func (s StoreSource) checkAddress() error {
	switch s.Kind {
	case StoreFiles:
		return nil // checked when the folder is added
	case StoreBucket:
		_, err := s.bucketConfig(nil)
		return err
	case StoreStripe:
		if s.URL == "" {
			return nil
		}
	}
	_, err := parseStoreURL(s.URL, s.Kind.Label())
	return err
}

// keeper is a connector that can only put back what a copy or an old
// version exists of.
type keeper interface {
	// Kept says why a state cannot be put back, or "".
	Kept(ctx context.Context, object, id string, r Row) (why string, err error)
}

// merger is a connector that can combine a person's later work with what
// was there before the agent.
type merger interface {
	Merge(ctx context.Context, object, id, field string, agent, current, original any) (any, bool)
}

// guardian is a connector that knows when an object must not be removed.
type guardian interface {
	MayDelete(ctx context.Context, object, id string) (why string, err error)
}

func isMoney(object string) bool { return object == ObjectRefunds || object == ObjectCharges }

// moneyWord names a payment object for people.
func moneyWord(object string) string {
	if object == ObjectCharges {
		return "payment"
	}
	return "refund"
}

var errNoSuchObject = errors.New("unsupported object")

func (k StoreKind) check(object string) error {
	for _, o := range kindRules[k].objects {
		if o == object {
			return nil
		}
	}
	if k.IsShop() {
		return fmt.Errorf("%w: %q", ErrStoreObject, object)
	}
	return fmt.Errorf("%w for %s: %q", errNoSuchObject, k.Label(), object)
}

// Attach lets a place that is not saved yet keep copies on this computer.
func (l *Local) Attach(s *StoreSource) { s.l = l }

// RemoveStore forgets a recorded place and its change history. Copies of
// files go at the next clean-up, once nothing else needs them.
func (l *Local) RemoveStore(ctx context.Context, name string) error {
	if _, err := l.Store(ctx, name); err != nil {
		return err
	}
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, t := range []string{"rewind_store_rows", "rewind_store_changes", "rewind_store_recoveries", "rewind_file_index", "rewind_file_calls", "rewind_folder_state", "rewind_object_names"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+t+` WHERE source = ?`, name); err != nil {
			return fmt.Errorf("forget %s: %w", name, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM rewind_checkups WHERE kind = ? AND name = ?`, CleanupStore, name); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM rewind_store_sources WHERE name = ?`, name); err != nil {
		return err
	}
	return tx.Commit()
}
