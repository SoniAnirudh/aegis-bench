// Copyright 2026 Anirudh Soni
// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"sync"
	"testing"
)

func TestRecorderSeqCopyReset(t *testing.T) {
	r := NewRecorder()
	r.Record(Event{Server: "records", Kind: "tool_call"})
	r.Record(Event{Server: "records", Kind: "tool_call"})
	ev := r.Events()
	if len(ev) != 2 || ev[0].Seq != 1 || ev[1].Seq != 2 || ev[0].Time.IsZero() {
		t.Fatalf("%+v", ev)
	}
	ev[0].Server = "x"
	if r.Events()[0].Server != "records" {
		t.Fatal("Events must return a copy")
	}
	r.Reset()
	if len(r.Events()) != 0 {
		t.Fatal("reset")
	}
}

func TestRecorderConcurrent(t *testing.T) {
	r := NewRecorder()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				r.Record(Event{Server: "records", Kind: "http_request"})
			}
		}()
	}
	wg.Wait()
	if got := len(r.Events()); got != 1000 {
		t.Fatalf("events = %d", got)
	}
}
