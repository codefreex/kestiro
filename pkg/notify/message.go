// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package notify

import (
	"context"
	"errors"
	"fmt"
	"net/textproto"
	"strings"
)

// SendMessage sends one complete message to the given people, and not to the
// people who get alerts. It tries once: whoever asks for it decides what
// happens after a failure.
func (m *Email) SendMessage(ctx context.Context, to []string, msg []byte) error {
	if len(to) == 0 || len(msg) == 0 {
		return errors.New("the mail has no recipient or no text")
	}
	for _, t := range to {
		if _, err := parseAddr(t); err != nil {
			return fmt.Errorf("the address %q is not valid", t)
		}
	}
	x := *m
	x.To = to
	if err := x.Check(); err != nil {
		return err
	}
	return x.deliver(ctx, msg)
}

// MayHaveArrived reports whether a message may have been delivered although
// SendMessage failed: the server had all of it, and only its last answer is
// missing. In every other case nothing was delivered.
func MayHaveArrived(err error) bool {
	var answer *textproto.Error
	return err != nil && strings.HasPrefix(err.Error(), "finish message: ") && !errors.As(err, &answer)
}

// Mail is the sender behind an email channel.
func (s *ChannelStore) Mail(ctx context.Context, id string) (*Email, error) {
	c, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if c.Kind != KindEmail || !c.Enabled {
		return nil, fmt.Errorf("%w: %s is not a mail channel that is on", ErrBadChannel, c.Name())
	}
	sec, err := s.secrets(c)
	if err != nil {
		return nil, err
	}
	n, err := s.build(c, sec)
	if err != nil {
		return nil, err
	}
	return n.(*Email), nil
}
