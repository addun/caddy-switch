package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fake Caddy admin API on a unix socket
func fakeCaddy(t *testing.T, adaptStatus int) (sock string, loaded *string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "cs") // short path: unix socket limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock = filepath.Join(dir, "a.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var got string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /adapt", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Header.Get("Content-Type") != "text/caddyfile" || !strings.Contains(string(b), "import") {
			t.Errorf("bad adapt request: %q %q", r.Header.Get("Content-Type"), b)
		}
		if adaptStatus != 200 {
			w.WriteHeader(adaptStatus)
			_, _ = w.Write([]byte(`{"error":"parsing caddyfile tokens: bad block"}`))
			return
		}
		_, _ = w.Write([]byte(`{"result":{"apps":{"http":{}}},"warnings":[]}`))
	})
	mux.HandleFunc("POST /load", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return sock, &got
}

func caddyfile(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "Caddyfile")
	_ = os.WriteFile(p, []byte("import /etc/caddy/sites/enabled/*.caddy\n"), 0o644)
	return p
}

func TestApplyAdaptsThenLoads(t *testing.T) {
	sock, loaded := fakeCaddy(t, 200)
	if err := NewCaddy(sock, caddyfile(t)).Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if *loaded != `{"apps":{"http":{}}}` {
		t.Fatalf("loaded = %q", *loaded)
	}
}

func TestApplySurfacesAdaptErrorAndSkipsLoad(t *testing.T) {
	sock, loaded := fakeCaddy(t, 400)
	err := NewCaddy(sock, caddyfile(t)).Apply(context.Background())
	if err == nil || !strings.Contains(err.Error(), "bad block") {
		t.Fatalf("err = %v", err)
	}
	if *loaded != "" {
		t.Fatal("must not /load after a failed /adapt")
	}
}

func TestApplyWhenCaddyDown(t *testing.T) {
	if err := NewCaddy("/nonexistent/sock", caddyfile(t)).Apply(context.Background()); err == nil {
		t.Fatal("want error")
	}
}
