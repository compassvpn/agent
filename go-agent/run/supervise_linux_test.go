//go:build linux

package run

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TestHelperTool is the child that the supervise tests start: this test
// binary again, with HELPER_TOOL set.
func TestHelperTool(t *testing.T) {
	mode := os.Getenv("HELPER_TOOL")
	if mode == "" {
		return
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM)
	fmt.Println("hello")
	fmt.Fprint(os.Stderr, "no newline")
	if mode == "exit" {
		os.Exit(3)
	}
	<-sig
	fmt.Println("\nbye")
	os.Exit(4)
}

func TestSuperviseRestarts(t *testing.T) {
	t.Setenv("HELPER_TOOL", "exit")
	restartDelay = 100 * time.Millisecond
	var out syncBuffer
	var wg sync.WaitGroup
	stop := supervise(context.Background(), &wg, &out, "helper", os.Args[0], "-test.run=^TestHelperTool$")
	waitFor(t, &out, "tool=helper hello\ntool=helper no newline\n", 2)
	stop()
	wg.Wait()
}

func TestSuperviseStops(t *testing.T) {
	t.Setenv("HELPER_TOOL", "wait")
	var out syncBuffer
	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(context.Background())
	supervise(ctx, &wg, &out, "helper", os.Args[0], "-test.run=^TestHelperTool$")
	waitFor(t, &out, "tool=helper hello\n", 1)
	start := time.Now()
	cancel() // what SIGTERM does to the agent
	wg.Wait()
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the stop took %v", d)
	}
	if want := "tool=helper hello\ntool=helper no newline\ntool=helper bye\n"; out.String() != want {
		t.Fatalf("got %q, want %q", out.String(), want)
	}
}

// syncBuffer is a bytes.Buffer the test reads while a child writes to it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// waitFor waits up to 10 s for out to hold s n times.
func waitFor(t *testing.T, out *syncBuffer, s string, n int) {
	t.Helper()
	for range 200 {
		if strings.Count(out.String(), s) >= n {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("want %q %d times, got %q", s, n, out.String())
}
