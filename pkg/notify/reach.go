// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package notify

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
)

// reachError says in plain words why a place could not be reached. The cause
// stays inside for errors.Is and errors.As.
type reachError struct {
	what, why string
	err       error
}

func (e *reachError) Error() string { return e.what + " could not be reached: " + e.why }
func (e *reachError) Unwrap() error { return e.err }

// unreachable wraps a network error. what names the place without its
// address where the address is a secret.
func unreachable(what string, err error) error {
	return &reachError{what: what, why: whyUnreachable(err), err: err}
}

func whyUnreachable(err error) string {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var record tls.RecordHeaderError
	var ne net.Error
	text := strings.ToLower(err.Error())
	switch {
	case errors.As(err, &dns) && dns.IsNotFound:
		return "there is no computer called " + dns.Name
	case errors.As(err, &host):
		return "its certificate is for another name"
	case errors.As(err, &cert), errors.As(err, &unknown):
		return "its certificate is not trusted by this computer"
	case errors.As(err, &record):
		return "it does not speak TLS on this port"
	case errors.Is(err, syscall.ECONNREFUSED), strings.Contains(text, "refused"):
		return "nothing answers at this address and port"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "it did not answer in time"
	case strings.Contains(text, "unreachable"), strings.Contains(text, "no route"):
		return "there is no network connection to it"
	case strings.Contains(text, "reset"), strings.Contains(text, "forcibly closed"), strings.Contains(text, "eof"):
		return "it ended the connection"
	}
	return err.Error()
}
