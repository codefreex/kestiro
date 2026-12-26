// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package s3

import (
	"bufio"
	"errors"
	"io"
	"strconv"
	"strings"
)

// Streaming reports whether a body is sent in signed pieces ("aws-chunked"),
// as the AWS libraries do by default.
func Streaming(payload string) bool { return strings.HasPrefix(payload, "STREAMING-") }

// Unchunk reads the content out of such a body. The pieces' own signatures
// are not checked: the first signature covers how long the content is, and
// the body arrives over the same connection.
func Unchunk(r io.Reader, size int64) io.Reader {
	return &unchunker{r: bufio.NewReaderSize(r, 64<<10), want: size}
}

type unchunker struct {
	r          *bufio.Reader
	left       int64
	got, want  int64
	started    bool
	end        bool
	unreadable error
}

var errChunks = errors.New("the upload's pieces cannot be read")

func (u *unchunker) Read(p []byte) (int, error) {
	for u.left == 0 {
		if u.unreadable != nil {
			return 0, u.unreadable
		}
		if u.end {
			if u.want >= 0 && u.got != u.want {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, io.EOF
		}
		if err := u.next(); err != nil {
			u.unreadable = err
			return 0, err
		}
	}
	if int64(len(p)) > u.left {
		p = p[:u.left]
	}
	n, err := u.r.Read(p)
	u.left -= int64(n)
	u.got += int64(n)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	if u.want >= 0 && u.got > u.want {
		return n, errChunks
	}
	return n, err
}

func (u *unchunker) line() (string, error) {
	s, err := u.r.ReadString('\n')
	if err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return "", err
	}
	if len(s) > 4096 {
		return "", errChunks
	}
	return strings.TrimRight(s, "\r\n"), nil
}

func (u *unchunker) next() error {
	if u.started { // the line end after the piece before
		s, err := u.line()
		if err != nil {
			return err
		}
		if s != "" {
			return errChunks
		}
	}
	u.started = true
	s, err := u.line()
	if err != nil {
		return err
	}
	size, _, _ := strings.Cut(s, ";")
	n, err := strconv.ParseInt(size, 16, 63)
	if err != nil || n < 0 {
		return errChunks
	}
	if n > 0 {
		u.left = n
		return nil
	}
	u.end = true
	for { // trailers, up to an empty line
		s, err := u.line()
		if err != nil || s == "" {
			return nil
		}
	}
}
