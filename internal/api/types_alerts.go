// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import "time"

// Types of docs/api/fragments/alerts.openapi.yaml: where alerts go, which
// ones, when, and who may answer them.

// AlertChannelSettings are the parts of a channel that are not secret.
type AlertChannelSettings struct {
	Label        string            `json:"label,omitempty"`
	Host         string            `json:"host,omitempty"`
	Port         int               `json:"port,omitempty"`
	Security     string            `json:"security,omitempty"`
	Username     string            `json:"username,omitempty"`
	From         string            `json:"from,omitempty"`
	To           []string          `json:"to,omitempty"`
	URL          string            `json:"url,omitempty"`
	SlackChannel string            `json:"slack_channel,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
}

// AlertDelivery is the last message a channel got.
type AlertDelivery struct {
	EventType string    `json:"event_type"`
	OK        bool      `json:"ok"`
	Error     string    `json:"error,omitempty"`
	At        time.Time `json:"at"`
}

// AlertChannelView is one place alerts go to. Secrets are never part of it.
type AlertChannelView struct {
	ID           string               `json:"id"`
	Kind         string               `json:"kind"`
	KindLabel    string               `json:"kind_label"`
	Name         string               `json:"name"`
	Enabled      bool                 `json:"enabled"`
	Categories   []string             `json:"categories"`
	IgnoreQuiet  bool                 `json:"ignore_quiet"`
	Settings     AlertChannelSettings `json:"settings"`
	FromFile     bool                 `json:"from_file"`
	Problem      string               `json:"problem,omitempty"`
	LastDelivery *AlertDelivery       `json:"last_delivery,omitempty"`
}

// AlertChannelInput creates or changes a channel. Fields left out keep their
// value; Secrets go to the key store and are never returned.
type AlertChannelInput struct {
	Kind        string                `json:"kind,omitempty"`
	Enabled     *bool                 `json:"enabled,omitempty"`
	Categories  *[]string             `json:"categories,omitempty"`
	IgnoreQuiet *bool                 `json:"ignore_quiet,omitempty"`
	Settings    *AlertChannelSettings `json:"settings,omitempty"`
	Secrets     map[string]string     `json:"secrets,omitempty"`
}

// AlertChannelSaved is a saved channel. SigningSecret is the new secret of a
// webhook, shown once so it can be given to the receiver.
type AlertChannelSaved struct {
	Channel       AlertChannelView `json:"channel"`
	SigningSecret string           `json:"signing_secret,omitempty"`
}

// AlertCategoryView is one group of alerts a channel can get.
type AlertCategoryView struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	About   string `json:"about"`
	Default bool   `json:"default"`
}

// AlertQuietHours hold back what is not urgent.
type AlertQuietHours struct {
	Enabled    bool   `json:"enabled"`
	From       string `json:"from"`
	To         string `json:"to"`
	Zone       string `json:"zone,omitempty"`
	HoldUrgent bool   `json:"hold_urgent"`
}

// AlertDueDays is the time to fix a finding, by severity.
type AlertDueDays struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// AlertRules apply to every channel.
type AlertRules struct {
	Quiet           AlertQuietHours `json:"quiet"`
	GroupSeconds    int             `json:"group_seconds"`
	MaxPerMinute    int             `json:"max_per_minute"`
	ReminderMinutes int             `json:"reminder_minutes"`
	ConsoleURL      string          `json:"console_url,omitempty"`
	DueDays         AlertDueDays    `json:"due_days"`
}

// ApproverView is a person who may answer held actions.
type ApproverView struct {
	Name      string   `json:"name"`
	Email     string   `json:"email,omitempty"`
	SlackTeam string   `json:"slack_team,omitempty"`
	SlackUser string   `json:"slack_user,omitempty"`
	Roles     []string `json:"roles"`
}

// ApproverBody adds or changes a person.
type ApproverBody struct {
	Email     string   `json:"email,omitempty"`
	SlackTeam string   `json:"slack_team,omitempty"`
	SlackUser string   `json:"slack_user,omitempty"`
	Roles     []string `json:"roles,omitempty"`
}

// AlertsView is everything the alert settings show.
type AlertsView struct {
	Channels   []AlertChannelView  `json:"channels"`
	Rules      AlertRules          `json:"rules"`
	Categories []AlertCategoryView `json:"categories"`
	People     []ApproverView      `json:"people"`
	// Waiting is how many alerts are not sent yet.
	Waiting int `json:"waiting"`
}

// AlertTestResult is what happened to a test alert.
type AlertTestResult struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

// AlertSentView is one message that was sent, or could not be.
type AlertSentView struct {
	Channel     string `json:"channel"`
	ChannelName string `json:"channel_name"`
	EventType   string `json:"event_type"`
	Title       string `json:"title,omitempty"`
	OK          bool   `json:"ok"`
	// Waiting is true while it is still to be sent or tried again.
	Waiting  bool      `json:"waiting"`
	Attempts int       `json:"attempts"`
	Error    string    `json:"error,omitempty"`
	At       time.Time `json:"at"`
}
