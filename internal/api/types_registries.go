// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import "time"

// Types of docs/api/fragments/automation.openapi.yaml: signed registries of
// skills and Guard policies.

// SkillRegistryView is one signed registry.
type SkillRegistryView struct {
	Name     string `json:"name"`
	Location string `json:"location"`
	Official bool   `json:"official"`
	// Keys are the fingerprints of the maintainers you trust, and Need how
	// many of them have to sign.
	Keys []string `json:"keys"`
	Need int      `json:"need"`
	// Ready is false while too few keys are known to install anything.
	Ready     bool       `json:"ready"`
	CheckedAt *time.Time `json:"checked_at,omitempty"`
}

// SkillRegistryBody adds a registry with the public keys to trust.
type SkillRegistryBody struct {
	Name     string   `json:"name"`
	Location string   `json:"location"`
	Keys     []string `json:"keys"`
	Need     int      `json:"need,omitempty"`
}

// RegistryItemView is one skill or Guard policy that can be installed.
type RegistryItemView struct {
	Kind        string   `json:"kind"`
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Version     string   `json:"version"`
	Licence     string   `json:"licence,omitempty"`
	Tools       []string `json:"tools"`
	MinLevel    string   `json:"min_level,omitempty"`
	Digest      string   `json:"digest"`
	// Installed is the version on this computer, or empty.
	Installed string `json:"installed,omitempty"`
	UpToDate  bool   `json:"up_to_date"`
	// Blocked says why it cannot be installed here, or nothing.
	Blocked string `json:"blocked,omitempty"`
}

// WithdrawnSkillView is an installed skill whose maintainers withdrew it.
type WithdrawnSkillView struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// RegistryItemsView is what a registry offers, after the signature check.
type RegistryItemsView struct {
	SignedBy  []string             `json:"signed_by"`
	ExpiresAt time.Time            `json:"expires_at"`
	Items     []RegistryItemView   `json:"items"`
	Withdrawn []WithdrawnSkillView `json:"withdrawn"`
}

// RegistryFileChange is a file an install adds, changes or removes.
type RegistryFileChange struct {
	Path  string `json:"path"`
	State string `json:"state"`
}

// RegistryReviewView is what a person looks at before an install.
type RegistryReviewView struct {
	Item     RegistryItemView     `json:"item"`
	SignedBy []string             `json:"signed_by"`
	Text     string               `json:"text"`
	Scripts  []string             `json:"scripts"`
	NewTools []string             `json:"new_tools"`
	Changes  []RegistryFileChange `json:"changes"`
}

// RegistryInstallBody installs exactly the content a person looked at.
type RegistryInstallBody struct {
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

// RegistryInstalledView is what was installed.
type RegistryInstalledView struct {
	Item     RegistryItemView `json:"item"`
	SignedBy []string         `json:"signed_by"`
	Skill    *SkillView       `json:"skill,omitempty"`
}
