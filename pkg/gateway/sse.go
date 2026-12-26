// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"strings"
)

// sseEvent is one server-sent event.
type sseEvent struct {
	ID    string
	Event string
	Data  []byte
	Retry string
	// raw is the event exactly as received (for relaying unchanged).
	raw []byte
}

// sseReader reads server-sent events (text/event-stream).
type sseReader struct {
	br *bufio.Reader
}

func newSSEReader(r io.Reader) *sseReader { return &sseReader{br: bufio.NewReaderSize(r, 64<<10)} }

// Next returns the next event. Comment-only blocks are returned with no
// data so they can be relayed (servers use them as keep-alives).
func (s *sseReader) Next() (*sseEvent, error) {
	ev := &sseEvent{}
	var raw bytes.Buffer
	var data [][]byte
	sawField := false
	for {
		line, err := s.br.ReadBytes('\n')
		if len(line) > maxMessage {
			return nil, io.ErrShortBuffer
		}
		if err != nil {
			if err == io.EOF && (sawField || len(line) > 0) {
				raw.Write(line)
				s.field(ev, &data, line)
				ev.Data = bytes.Join(data, []byte("\n"))
				ev.raw = raw.Bytes()
				return ev, nil
			}
			return nil, err
		}
		raw.Write(line)
		trimmed := bytes.TrimRight(line, "\r\n")
		if len(trimmed) == 0 {
			if !sawField {
				raw.Reset()
				continue
			}
			ev.Data = bytes.Join(data, []byte("\n"))
			ev.raw = raw.Bytes()
			return ev, nil
		}
		sawField = true
		s.field(ev, &data, trimmed)
	}
}

func (s *sseReader) field(ev *sseEvent, data *[][]byte, line []byte) {
	line = bytes.TrimRight(line, "\r\n")
	if len(line) == 0 || line[0] == ':' {
		return
	}
	name, value, _ := bytes.Cut(line, []byte(":"))
	value = bytes.TrimPrefix(value, []byte(" "))
	switch string(name) {
	case "data":
		*data = append(*data, append([]byte(nil), value...))
	case "id":
		ev.ID = string(value)
	case "event":
		ev.Event = string(value)
	case "retry":
		ev.Retry = string(value)
	}
}

// writeSSE writes one event and flushes it.
func writeSSE(w http.ResponseWriter, id, event string, data []byte) error {
	var b strings.Builder
	if id != "" {
		b.WriteString("id: " + id + "\n")
	}
	if event != "" {
		b.WriteString("event: " + event + "\n")
	}
	for _, line := range strings.Split(string(data), "\n") {
		b.WriteString("data: " + line + "\n")
	}
	b.WriteString("\n")
	if _, err := io.WriteString(w, b.String()); err != nil {
		return err
	}
	flush(w)
	return nil
}

func flush(w http.ResponseWriter) {
	_ = http.NewResponseController(w).Flush()
}
