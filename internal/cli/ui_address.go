// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"fmt"
	"net"
	"strconv"

	"github.com/codefreex/kestiro/pkg/core"
)

// listenConsole opens the console's port on this computer only. The console
// is opened as http://localhost, because browsers give fingerprint, face
// and PIN prompts to localhost and not to 127.0.0.1. localhost can also
// mean ::1, so the same port is taken there: another program cannot answer
// in the console's place.
func listenConsole(port int) (lns []net.Listener, addr string, err error) {
	six := false
	if l, err := net.Listen("tcp", "[::1]:0"); err == nil {
		l.Close()
		six = true
	}
	want := port
	for range 20 {
		four, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			if want == 7420 && port == 7420 {
				port = 0
				continue
			}
			if port != 0 {
				return nil, "", core.Usage("port %d on 127.0.0.1 is in use; choose another with --port, or leave it out to pick a free one", port)
			}
			return nil, "", fmt.Errorf("listen on 127.0.0.1: %w", err)
		}
		n := four.Addr().(*net.TCPAddr).Port
		addr = net.JoinHostPort("localhost", strconv.Itoa(n))
		if !six {
			return []net.Listener{four}, addr, nil
		}
		other, err := net.Listen("tcp", net.JoinHostPort("::1", strconv.Itoa(n)))
		if err == nil {
			return []net.Listener{four, other}, addr, nil
		}
		four.Close()
		if want == 7420 && port == 7420 {
			port = 0
			continue
		}
		if port != 0 {
			return nil, "", core.Usage("port %d on localhost is in use by another program; choose another with --port, or leave it out to pick a free one", port)
		}
	}
	return nil, "", fmt.Errorf("no free port was found for the console")
}
