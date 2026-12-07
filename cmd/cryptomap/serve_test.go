package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Parag08/cryptomap/internal/config"
)

func TestServeNeedsItsRequiredVariables(t *testing.T) {
	t.Setenv("CRYPTOMAP_ENV", "production")
	for _, name := range []string{"CRYPTOMAP_HTTP_ADDR", "CRYPTOMAP_DATABASE_URL", "CRYPTOMAP_SECRET_KEY"} {
		t.Setenv(name, "")
	}
	_, err := run(t, "serve")
	if err == nil {
		t.Fatal("want an error")
	}
	for _, name := range []string{"CRYPTOMAP_HTTP_ADDR", "CRYPTOMAP_DATABASE_URL", "CRYPTOMAP_SECRET_KEY"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error does not name %s: %v", name, err)
		}
	}
}

// syncBuffer lets the test read the log while the server goroutine writes it.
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

func TestServeShutsDownGracefully(t *testing.T) {
	// Pick a free port, then release it for serve to bind.
	var lc net.ListenConfig
	probe, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	_ = probe.Close()

	cfg := config.Server{
		HTTPAddr: addr, ReadHeaderTimeout: time.Second, ReadTimeout: time.Second,
		WriteTimeout: 5 * time.Second, IdleTimeout: time.Second, ShutdownTimeout: 5 * time.Second,
	}
	started, release := make(chan struct{}), make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		_, _ = io.WriteString(w, "finished")
	})

	logs := &syncBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, slog.New(slog.NewJSONHandler(logs, nil)), cfg, handler) }()

	// A request that is still running when shutdown starts must complete.
	type result struct {
		body string
		err  error
	}
	got := make(chan result, 1)
	go func() {
		var res *http.Response
		var err error
		for range 50 { // wait for the listener
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+addr+"/", nil)
			if res, err = http.DefaultClient.Do(req); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil {
			got <- result{err: err}
			return
		}
		defer func() { _ = res.Body.Close() }()
		b, err := io.ReadAll(res.Body)
		got <- result{string(b), err}
	}()

	<-started
	cancel()
	select {
	case err := <-done:
		t.Fatalf("serve returned before the in-flight request finished: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)

	if r := <-got; r.err != nil || r.body != "finished" {
		t.Errorf("in-flight request: %q, %v", r.body, r.err)
	}
	if err := <-done; err != nil {
		t.Errorf("serve: %v", err)
	}
	if out := logs.String(); !strings.Contains(out, "listening") || !strings.Contains(out, "shutting down") {
		t.Errorf("log: %s", out)
	}
}

func TestServeFailsWhenAddressIsTaken(t *testing.T) {
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	err = serve(context.Background(), slog.New(slog.DiscardHandler), config.Server{HTTPAddr: ln.Addr().String()}, http.NotFoundHandler())
	if err == nil || !strings.Contains(err.Error(), "listen on") {
		t.Errorf("got %v", err)
	}
}
