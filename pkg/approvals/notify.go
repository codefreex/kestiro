// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package approvals

import (
	"context"
	"fmt"
	"strings"

	"github.com/codefreex/kestiro/pkg/notify"
)

// UseDeviceVerifier makes gate requests require a presence proof from a
// device registered with AddDevice.
func (s *Service) UseDeviceVerifier() { s.opts.Presence = DeviceVerifier{S: s} }

// ConfirmOn makes passkeys count when they answer on the console at these
// addresses.
func (s *Service) ConfirmOn(origins func() []string) {
	s.opts.Presence = DeviceVerifier{S: s, Origins: origins}
}

// sourceLabel is the customer-facing name of a source.
func sourceLabel(s Source) string {
	switch s {
	case SourceGuard:
		return "Guard"
	case SourceFix:
		return "Fix"
	case SourceRecovery:
		return "Recovery"
	case SourceDisclosure:
		return "Report to a third party"
	case SourceAutonomy:
		return "Kestiro action"
	}
	return string(s)
}

// AlertFor builds the alert for a request: what the agent wants to do, the
// risk, why it was held and the time left. The text is redacted again by the
// notify package before it leaves the machine.
func AlertFor(r Record) notify.Event {
	danger, severity := risk(r)
	fields := []notify.Field{
		{Label: "Affects", Value: r.Target},
		{Label: "Asked by", Value: r.Who},
		{Label: "Risk", Value: danger},
	}
	if why, _ := r.Data["reason"].(string); strings.TrimSpace(why) != "" {
		fields = append(fields, notify.Field{Label: "Why it was held", Value: why})
	}
	fields = append(fields,
		notify.Field{Label: "Undo", Value: r.UndoText()},
		notify.Field{Label: "Time left", Value: timeLeft(r.ExpiresAt.Sub(r.CreatedAt)) + ", until " + r.ExpiresAt.Local().Format("15:04 MST on 2 January") + ". It is denied if nobody answers."})
	if len(r.Approvers) > 0 {
		fields = append(fields, notify.Field{Label: "Who can approve", Value: strings.Join(r.Approvers, ", ")})
	}
	if v, _ := r.Data[DataLeftOut].(string); v != "" {
		fields = append(fields, notify.Field{Label: "Not shown here", Value: v + ". Read all of it before you answer: kestiro guard approvals"})
	}
	command := "kestiro guard approvals approve " + r.ID
	answer := "Open Approvals in Kestiro, or run in your own terminal: " + command
	if r.Gate {
		answer += ". It needs confirmation from a registered device."
	}
	fields = append(fields, notify.Field{Label: "To answer", Value: answer})
	return notify.Event{
		ID:       r.ID,
		Type:     notify.EventGuardApprovalRequested,
		Time:     r.CreatedAt,
		Title:    "Approve or deny: " + what(r),
		Summary:  sourceLabel(r.Source) + " holds this until a person answers: " + r.What,
		Severity: severity,
		Fields:   fields,
		Urgent:   true,
		Thread:   "approval:" + r.ID,
		Approval: &notify.Approval{ID: r.ID, ExpiresAt: r.ExpiresAt, AllowStop: r.Source == SourceGuard || r.Source == SourceAutonomy, NeedsDevice: r.Gate, Command: command},
	}
}

// DispatcherNotifier sends approval requests through a notify.Dispatcher
// (Slack, email, webhooks). The phone relay plugs in the same way.
type DispatcherNotifier struct {
	D *notify.Dispatcher
}

// Name implements Notifier.
func (n DispatcherNotifier) Name() string { return "alerts" }

// NotifyApproval implements Notifier.
func (n DispatcherNotifier) NotifyApproval(ctx context.Context, r Record) error {
	if n.D == nil || len(n.D.Channels) == 0 {
		return nil
	}
	if _, err := n.D.Send(ctx, AlertFor(r)); err != nil {
		return fmt.Errorf("send approval request: %w", err)
	}
	return nil
}

// NotifierFunc adapts a function to Notifier.
type NotifierFunc struct {
	ChannelName string
	F           func(ctx context.Context, r Record) error
}

// Name implements Notifier.
func (f NotifierFunc) Name() string { return f.ChannelName }

// NotifyApproval implements Notifier.
func (f NotifierFunc) NotifyApproval(ctx context.Context, r Record) error { return f.F(ctx, r) }
