// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestBus_PublishWhileStreamsCloseDoesNotPanic: consoles open and close the
// event stream all the time (every reload and reconnect unsubscribes), while
// watchers and handlers publish. Publish used to copy the subscriber channels,
// release the lock and then send; a stream closing in between closed its
// channel, and the send panicked. In a watcher goroutine that ended the whole
// kestiro ui process. Server.Close (closeAll) racing a running job hit the
// same panic.
func TestBus_PublishWhileStreamsCloseDoesNotPanic(t *testing.T) {
	e := newTestEnv(t)
	b := e.srv.bus
	stop := make(chan struct{})
	var published atomic.Int64
	var wg sync.WaitGroup
	panicked := make(chan any, 64)
	guard := func(f func()) {
		defer wg.Done()
		defer func() {
			if v := recover(); v != nil {
				panicked <- v
			}
		}()
		f()
	}
	// Many idle subscribers widen the window between the copy and the send.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go guard(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				var ids []int
				for k := 0; k < 64; k++ {
					id, _ := b.subscribe()
					ids = append(ids, id)
				}
				for _, id := range ids {
					b.unsubscribe(id)
				}
			}
		})
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go guard(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				b.Publish(RuntimeEvent{Source: "scan", Kind: "scan.progress", Title: "progress"})
				published.Add(1)
			}
		})
	}
	time.Sleep(3 * time.Second)
	close(stop)
	wg.Wait()
	// Publishing after every stream was closed (Server.Close) must also be safe.
	id, _ := b.subscribe()
	_ = id
	b.closeAll()
	func() {
		defer func() {
			if v := recover(); v != nil {
				panicked <- v
			}
		}()
		b.Publish(RuntimeEvent{Source: "system", Kind: "system.note", Title: "after close"})
	}()
	close(panicked)
	for v := range panicked {
		t.Fatalf("publish panicked while streams closed (%d events published): %v", published.Load(), v)
	}
	if published.Load() == 0 {
		t.Fatal("nothing was published")
	}
}
